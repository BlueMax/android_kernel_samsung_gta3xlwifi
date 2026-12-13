// SPDX-License-Identifier: GPL-2.0
/* Real sparse UID permission storage for the selected A17 seven-bit contract.
 * This implements NoInternet at inet creation, not LNA/loopback/metrics or a
 * complete provider. It is NOT BPF storage emulation or a readiness signal.
 */
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/vmalloc.h>
#include <uapi/linux/netfilter/gta3xlwifi_uid_permissions.h>
#include <net/gta3xlwifi_uid_permissions.h>

struct gta3xlwifi_uid_image {
    u64 revision;
    u32 count;
    struct gta3xlwifi_uid_permission_entry entries[];
};
static struct gta3xlwifi_uid_image __rcu *uid_image;

static u32 uid_image_lookup(const struct gta3xlwifi_uid_image *image, u32 uid)
{
    u32 low = 0, high = image ? image->count : 0;
    while (low < high) {
        u32 middle = low + (high - low) / 2;
        const struct gta3xlwifi_uid_permission_entry *entry = &image->entries[middle];
        if (entry->uid == uid)
            return entry->permissions;
        if (entry->uid < uid)
            low = middle + 1;
        else
            high = middle;
    }
    return 0; /* Actual A17 chunk default NONE; NoInternet is a negative bit. */
}

u32 gta3xlwifi_uid_permissions(u32 uid)
{
    u32 permissions;
    rcu_read_lock();
    permissions = uid_image_lookup(rcu_dereference(uid_image), uid);
    rcu_read_unlock();
    return permissions;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_uid_permissions);

int gta3xlwifi_uid_inet_create_check(void)
{
    u32 uid = from_kuid(&init_user_ns, current_uid());
    bool control = uid % 100000 < 10000;
    int result = 0;
    if (!control && gta3xlwifi_netpolicy_held())
        control = ns_capable(&init_user_ns, CAP_NET_ADMIN);
    rcu_read_lock();
    if (uid_image_lookup(rcu_dereference(uid_image), uid) & GTA3XLWIFI_UID_NO_INTERNET)
        result = -EPERM;
    else if (gta3xlwifi_netpolicy_held() && !control)
        result = -EAGAIN;
    rcu_read_unlock();
    /* Holding a transaction prevents unprivileged new fds during transient
     * grants/rollback. Trusted core/control tasks may create control sockets
     * while held, but NEVER bypass an actual NoInternet denial.
     */
    return result;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_uid_inet_create_check);

u32 gta3xlwifi_uid_permissions_features(void)
{
    u32 features = GTA3XLWIFI_UID_CAP_IMAGE;
#ifdef CONFIG_INET
    features |= GTA3XLWIFI_UID_CAP_CREATE4;
#endif
#if IS_ENABLED(CONFIG_IPV6)
    features |= GTA3XLWIFI_UID_CAP_CREATE6;
#endif
    return features;
}

static long uid_image_set(const struct gta3xlwifi_uid_permission_transfer *transfer)
{
    struct gta3xlwifi_uid_image *next, *old;
    size_t bytes = transfer->count * sizeof(next->entries[0]);
    u64 previous;
    u32 i;
    long result = 0;

    next = vzalloc(sizeof(*next) + bytes);
    if (!next)
        return -ENOMEM;
    next->count = transfer->count;
    next->revision = transfer->revision;
    if (bytes && copy_from_user(next->entries,
            (void __user *)(unsigned long)transfer->entries, bytes)) {
        result = -EFAULT;
        goto fail;
    }
    for (i = 0; i < next->count; ++i) {
        const struct gta3xlwifi_uid_permission_entry *entry = &next->entries[i];
        if (entry->uid > GTA3XLWIFI_UID_IMAGE_MAX_UID || !entry->permissions ||
            (entry->permissions & ~GTA3XLWIFI_UID_PERMISSION_MASK) ||
            (i && next->entries[i - 1].uid >= entry->uid)) {
            result = -EINVAL;
            goto fail;
        }
    }
    old = rcu_dereference_protected(uid_image, 1); /* owner dispatch mutex held */
    previous = old ? old->revision : 0;
    if (old && next->revision == previous && next->count == old->count &&
        !memcmp(next->entries, old->entries, bytes))
        goto fail; /* Idempotent acknowledgement, no replacement. */
    if (previous == ~0ULL) {
        result = -EOVERFLOW;
        goto fail;
    }
    if (next->revision != previous + 1) {
        result = -ESTALE;
        goto fail;
    }
    rcu_assign_pointer(uid_image, next);
    synchronize_rcu();
    vfree(old);
    return 0; /* No fallible operation/acknowledgement copy after publication. */
fail:
    vfree(next);
    return result;
}

static long uid_image_get(struct gta3xlwifi_uid_permission_transfer *transfer,
                          void __user *argument)
{
    struct gta3xlwifi_uid_image *image = rcu_dereference_protected(uid_image, 1);
    u32 capacity = transfer->count;
    u64 expected = transfer->revision;
    transfer->count = image ? image->count : 0;
    transfer->revision = image ? image->revision : 0;
    if (capacity) {
        if (!expected || expected != transfer->revision)
            return -ESTALE;
        if (capacity < transfer->count) {
            if (copy_to_user(argument, transfer, sizeof(*transfer)))
                return -EFAULT;
            return -ENOSPC;
        }
        if (image && image->count && copy_to_user(
                (void __user *)(unsigned long)transfer->entries, image->entries,
                image->count * sizeof(image->entries[0])))
            return -EFAULT;
    }
    if (copy_to_user(argument, transfer, sizeof(*transfer)))
        return -EFAULT;
    return 0;
}

long gta3xlwifi_uid_permissions_ioctl(unsigned int cmd, unsigned long arg)
{
    struct gta3xlwifi_uid_permission_transfer transfer;
    void __user *argument = (void __user *)arg;
    BUILD_BUG_ON(sizeof(transfer) != 24);
    BUILD_BUG_ON(sizeof(struct gta3xlwifi_uid_permission_entry) != 8);
    if (cmd != GTA3XLWIFI_UID_SET_IMAGE && cmd != GTA3XLWIFI_UID_GET_IMAGE)
        return -ENOTTY;
    if (!arg || copy_from_user(&transfer, argument, sizeof(transfer)))
        return -EFAULT;
    if (transfer.version != GTA3XLWIFI_UID_IMAGE_VERSION ||
        transfer.count > GTA3XLWIFI_UID_IMAGE_MAX_ENTRIES ||
        (!!transfer.count != !!transfer.entries))
        return -EINVAL;
    if (cmd == GTA3XLWIFI_UID_SET_IMAGE)
        return uid_image_set(&transfer);
    return uid_image_get(&transfer, argument);
}
MODULE_LICENSE("GPL");
