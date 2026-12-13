/* SPDX-License-Identifier: GPL-2.0 */
/* A real, opt-in packet barrier shared by IPv4 and IPv6 rule transactions.
 * The owner must first install and verify guard/DROP rules at its required
 * hooks in BOTH families. This module never installs rules or advertises
 * networking readiness. Ordinary owner/qtaguid matching is unchanged.
 */
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/gta3xlwifi_netpolicy.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/user_namespace.h>
#include <uapi/linux/netfilter/gta3xlwifi_uid_permissions.h>
#include <net/gta3xlwifi_uid_permissions.h>
#include <uapi/linux/netfilter/gta3xlwifi_local_network.h>
#include <net/gta3xlwifi_local_network.h>
#include <net/gta3xlwifi_receive.h>
#include <net/gta3xlwifi_socket_tables.h>
#include <net/gta3xlwifi_loopback.h>
#include <net/gta3xlwifi_iface_stats.h>
#include <net/gta3xlwifi_packet_stats.h>
#include <net/gta3xlwifi_runtime_policy.h>
#include <uapi/linux/netfilter/gta3xlwifi_loopback.h>

static DEFINE_MUTEX(netpolicy_lock);
static struct file *netpolicy_owner_file;
static struct pid *netpolicy_owner_pid;
/* Descriptor table of the opener. flush() receives the closing table as id;
 * only that table (the owner's threads or its exit) may revoke the lease.
 * The debuggerd dispatch pseudothread shares the owner TGID but closes a
 * private copy of the table, which must not revoke the live owner. */
static fl_owner_t netpolicy_owner_files;
static bool netpolicy_held = true;
/* Packet/socket gate, separate from the update lease (gate-split, 2026-11-21).
 * Closed before the first RELEASE, on HOLD, on owner close/exit and on every
 * netd failure path (quarantine closes the lease). HOLD with argument
 * GTA3XLWIFI_NETPOLICY_HOLD_UPDATE_ARG grants the update lease WITHOUT closing it
 * (same ioctl number, so the existing netd SELinux xperm list is unchanged): each family table swap is atomic, so a
 * normal policy update no longer blackholes every app for its duration. */
static bool netpolicy_gate_closed = true;

bool gta3xlwifi_netpolicy_held(void)
{
	return smp_load_acquire(&netpolicy_gate_closed);
}
EXPORT_SYMBOL_GPL(gta3xlwifi_netpolicy_held);


static bool netpolicy_privileged(void)
{
	return uid_eq(current_euid(), GLOBAL_ROOT_UID) &&
		ns_capable(&init_user_ns, CAP_NET_ADMIN);
}

/* Ordinary helper children perform iptables syscalls; the root/init capability
 * check and exclusive held lease serialize private table commits. No private
 * FD is exposed and no foreign table is affected by these helpers.
 */
int gta3xlwifi_socket_update_begin(const char *name)
{
    if (strcmp(name, GTA3XLWIFI_SOCKET_TABLE))
        return 0;
    if (!netpolicy_privileged())
        return -EPERM;
    mutex_lock(&netpolicy_lock);
    if (!netpolicy_owner_file || !READ_ONCE(netpolicy_held)) {
        mutex_unlock(&netpolicy_lock);
        return -EBUSY;
    }
    return 1;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_update_begin);
void gta3xlwifi_socket_update_end(int held)
{
    if (held == 1)
        mutex_unlock(&netpolicy_lock);
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_update_end);

static int netpolicy_open(struct inode *inode, struct file *file)
{
	int ret = 0;

	if (!netpolicy_privileged() || !task_tgid(current))
		return -EPERM;
	mutex_lock(&netpolicy_lock);
	if (netpolicy_owner_file) {
		ret = -EBUSY;
	} else {
		WRITE_ONCE(netpolicy_held, true);
		WRITE_ONCE(netpolicy_gate_closed, true);
		netpolicy_owner_file = file;
		netpolicy_owner_pid = get_pid(task_tgid(current));
		netpolicy_owner_files = current->files;
		gta3xlwifi_runtime_invalidate();
		/* Drain any packet that entered before the lease was held. */
		synchronize_net();
	}
	mutex_unlock(&netpolicy_lock);
	return ret;
}

static void netpolicy_drop_lease(struct file *file, fl_owner_t id,
				 bool final_release)
{
	mutex_lock(&netpolicy_lock);
	if (netpolicy_owner_file == file &&
	    (final_release || (netpolicy_owner_pid == task_tgid(current) &&
			       id == netpolicy_owner_files))) {
		WRITE_ONCE(netpolicy_held, true);
		WRITE_ONCE(netpolicy_gate_closed, true);
		/* Closing/exit must finish holding before the close completes. */
		synchronize_net();
		gta3xlwifi_runtime_invalidate();
		netpolicy_owner_file = NULL;
		put_pid(netpolicy_owner_pid);
		netpolicy_owner_pid = NULL;
		netpolicy_owner_files = NULL;
	}
	mutex_unlock(&netpolicy_lock);
}

/* flush runs on every owner descriptor close, not just the final file ref.
 * Neither a forked child's close nor a same-TGID private table copy (the
 * debuggerd pseudothread) may revoke the live owner's lease. */
static int netpolicy_flush(struct file *file, fl_owner_t id)
{
	netpolicy_drop_lease(file, id, false);
	return 0;
}

static int netpolicy_release(struct inode *inode, struct file *file)
{
	/* Final release can run in a worker or the last inheriting child. */
	netpolicy_drop_lease(file, NULL, true);
	return 0;
}

/* Separate exact dispatch prevents new operations falling through the old
 * RELEASE branch. Same owner/TGID/root/init-namespace checks apply to every op.
 */
/* One exact operation list for both public dispatch and authenticated routing. */
static bool netpolicy_image_command(unsigned int cmd)
{
    switch(cmd){
    case GTA3XLWIFI_UID_FEATURES:
    case GTA3XLWIFI_UID_SET_IMAGE:
    case GTA3XLWIFI_UID_GET_IMAGE:
    case GTA3XLWIFI_LNA_SET_IMAGE:
    case GTA3XLWIFI_LNA_GET_IMAGE:
    case GTA3XLWIFI_LOOPBACK_GET_EVENTS:
    case GTA3XLWIFI_IFACE_STATS_GET:
    case GTA3XLWIFI_IFACE_NAMES_GET:
    case GTA3XLWIFI_STATS_GET_STATE:
    case GTA3XLWIFI_STATS_READ:
    case GTA3XLWIFI_STATS_SWAP:
    case GTA3XLWIFI_STATS_ACK:
    case GTA3XLWIFI_STATS_EDIT:
    case GTA3XLWIFI_UID_CLEANUP:
    case GTA3XLWIFI_RUNTIME_GET:
    case GTA3XLWIFI_RUNTIME_SET:
        return true;
    default:return false;
    }
}
static long netpolicy_image_ioctl(struct file *file, unsigned int cmd,
                                  unsigned long arg)
{
	long ret;
	if (!netpolicy_image_command(cmd))
		return -ENOTTY;
	if (cmd == GTA3XLWIFI_UID_FEATURES && arg)
		return -EINVAL;
	if (cmd != GTA3XLWIFI_UID_FEATURES && !arg)
		return -EFAULT;
	if (!netpolicy_privileged())
		return -EPERM;
	mutex_lock(&netpolicy_lock);
	if (!netpolicy_owner_file)
		ret = -ENOTCONN;
	else if (netpolicy_owner_file != file ||
	         netpolicy_owner_pid != task_tgid(current))
		ret = -EPERM;
	else if (cmd == GTA3XLWIFI_UID_FEATURES)
		ret = gta3xlwifi_uid_permissions_features() | GTA3XLWIFI_UID_CAP_LNA_STORE |
		      gta3xlwifi_lna_packet_features() | gta3xlwifi_receive_features() | gta3xlwifi_egress_features() | gta3xlwifi_loopback_features() |
		      gta3xlwifi_socket_tables_features() | gta3xlwifi_iface_stats_features() | gta3xlwifi_packet_stats_features() | gta3xlwifi_packet_hooks_features() | gta3xlwifi_runtime_features();
	else if ((cmd == GTA3XLWIFI_UID_SET_IMAGE || cmd == GTA3XLWIFI_LNA_SET_IMAGE || cmd == GTA3XLWIFI_RUNTIME_SET) &&
	         !READ_ONCE(netpolicy_held))
		ret = -EBUSY;
	else if (cmd == GTA3XLWIFI_RUNTIME_GET || cmd == GTA3XLWIFI_RUNTIME_SET)
		ret = gta3xlwifi_runtime_ioctl(cmd, arg);
	else if (cmd == GTA3XLWIFI_STATS_GET_STATE || cmd == GTA3XLWIFI_STATS_READ || cmd == GTA3XLWIFI_STATS_SWAP || cmd == GTA3XLWIFI_STATS_ACK || cmd == GTA3XLWIFI_STATS_EDIT || cmd == GTA3XLWIFI_UID_CLEANUP)
		ret = gta3xlwifi_packet_stats_ioctl(cmd, arg);
	else if (cmd == GTA3XLWIFI_IFACE_STATS_GET || cmd == GTA3XLWIFI_IFACE_NAMES_GET)
		ret = gta3xlwifi_iface_stats_ioctl(cmd, arg);
	else if (cmd == GTA3XLWIFI_LOOPBACK_GET_EVENTS)
		ret = gta3xlwifi_loopback_ioctl(cmd, arg);
	else if (cmd == GTA3XLWIFI_LNA_SET_IMAGE || cmd == GTA3XLWIFI_LNA_GET_IMAGE)
		ret = gta3xlwifi_lna_ioctl(cmd, arg);
	else
		ret = gta3xlwifi_uid_permissions_ioctl(cmd, arg);
	mutex_unlock(&netpolicy_lock);
	return ret;
}

static long netpolicy_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg)
{
	long ret = 0;

	if (netpolicy_image_command(cmd))
		return netpolicy_image_ioctl(file, cmd, arg);
	if (cmd != GTA3XLWIFI_NETPOLICY_ABI &&
	    cmd != GTA3XLWIFI_NETPOLICY_HOLD &&
	    cmd != GTA3XLWIFI_NETPOLICY_RELEASE &&
	    cmd != GTA3XLWIFI_NETPOLICY_STATE)
		return -ENOTTY;
	if (arg && !(cmd == GTA3XLWIFI_NETPOLICY_HOLD &&
		     arg == GTA3XLWIFI_NETPOLICY_HOLD_UPDATE_ARG))
		return -EINVAL;
	if (!netpolicy_privileged())
		return -EPERM;
	mutex_lock(&netpolicy_lock);
	if (!netpolicy_owner_file) {
		ret = -ENOTCONN;
	} else if (netpolicy_owner_file != file ||
		   netpolicy_owner_pid != task_tgid(current)) {
		ret = -EPERM;
	} else if (cmd == GTA3XLWIFI_NETPOLICY_ABI) {
		ret = GTA3XLWIFI_NETPOLICY_VERSION;
	} else if (cmd == GTA3XLWIFI_NETPOLICY_STATE) {
		ret = READ_ONCE(netpolicy_held) ? 1 : 0;
	} else if (cmd == GTA3XLWIFI_NETPOLICY_HOLD && arg) {
		/* Update lease only; an already closed gate stays closed. */
		WRITE_ONCE(netpolicy_held, true);
	} else if (cmd == GTA3XLWIFI_NETPOLICY_HOLD) {
		WRITE_ONCE(netpolicy_held, true);
		WRITE_ONCE(netpolicy_gate_closed, true);
		synchronize_net();
	} else if (gta3xlwifi_packet_stats_cleanup_pending()) {
		ret = -EBUSY;
	} else if (!gta3xlwifi_runtime_configured()) {
		ret = -EAGAIN;
	} else if (READ_ONCE(netpolicy_held)) {
		/* A packet may have fetched the old filter table before HOLD.
		 * Drain all such readers while closed before either family opens. */
		synchronize_net();
		smp_store_release(&netpolicy_held, false);
		smp_store_release(&netpolicy_gate_closed, false);
	}
	mutex_unlock(&netpolicy_lock);
	return ret;
}

static bool netpolicy_match(const struct sk_buff *skb,
			    struct xt_action_param *par)
{
	return smp_load_acquire(&netpolicy_gate_closed);
}

static int netpolicy_check(const struct xt_mtchk_param *par)
{
	const struct gta3xlwifi_netpolicy_match *info = par->matchinfo;
	unsigned int i;

	for (i = 0; i < sizeof(info->reserved); i++)
		if (info->reserved[i])
			return -EINVAL;
	return 0;
}

static const struct file_operations netpolicy_fops = {
	.owner = THIS_MODULE,
	.open = netpolicy_open,
	.flush = netpolicy_flush,
	.release = netpolicy_release,
	.unlocked_ioctl = netpolicy_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = netpolicy_ioctl,
#endif
};

static struct miscdevice netpolicy_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "gta3xlwifi_netpolicy",
	.fops = &netpolicy_fops,
	.mode = 0400,
};

static struct xt_match netpolicy_match_reg __read_mostly = {
	.name = GTA3XLWIFI_NETPOLICY_MATCH,
	.revision = 0,
	.family = NFPROTO_UNSPEC,
	.hooks = (1 << NF_INET_LOCAL_IN) | (1 << NF_INET_FORWARD) |
		 (1 << NF_INET_LOCAL_OUT),
	.match = netpolicy_match,
	.checkentry = netpolicy_check,
	.matchsize = sizeof(struct gta3xlwifi_netpolicy_match),
	.me = THIS_MODULE,
};

static int __init gta3xlwifi_netpolicy_init(void)
{
	int ret;

	ret = xt_register_match(&netpolicy_match_reg);
	if (ret)
		return ret;
	ret = misc_register(&netpolicy_device);
	if (ret)
		xt_unregister_match(&netpolicy_match_reg);
	return ret;
}
module_init(gta3xlwifi_netpolicy_init);
MODULE_DESCRIPTION("SM-T510 leased dual-stack netfilter transaction barrier");
MODULE_LICENSE("GPL");
MODULE_ALIAS("ipt_gta3xlwifi_guard");
MODULE_ALIAS("ip6t_gta3xlwifi_guard");
