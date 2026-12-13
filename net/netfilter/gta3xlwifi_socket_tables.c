/* SPDX-License-Identifier: GPL-2.0 */
/* Dedicated socket-stage tables, never a second traversal of foreign filters.
 * Registered default-DROP, without NF hook registration. Not backend readiness.
 */
#include <linux/module.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/if_ether.h>
#include <linux/slab.h>
#include <linux/percpu.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/sock.h>
#include <net/ip.h>
#include <net/gta3xlwifi_socket_tables.h>
#include <net/gta3xlwifi_uid_permissions.h>
#define SOCKET_HOOKS ((1U << NF_INET_LOCAL_IN) | (1U << NF_INET_LOCAL_OUT))
struct socket_tables {
    struct xt_table *v4, *v6;
};
static unsigned int socket_tables_id;
static bool socket_tables_registered;
static const struct xt_table socket_table4 = {
    .name = GTA3XLWIFI_SOCKET_TABLE, .valid_hooks = SOCKET_HOOKS,
    .me = THIS_MODULE, .af = NFPROTO_IPV4, .priority = NF_IP_PRI_FILTER,
};
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
static const struct xt_table socket_table6 = {
    .name = GTA3XLWIFI_SOCKET_TABLE, .valid_hooks = SOCKET_HOOKS,
    .me = THIS_MODULE, .af = NFPROTO_IPV6, .priority = NF_IP6_PRI_FILTER,
};
#endif
static bool socket_match_safe(const struct xt_entry_match *match)
{
    const char *name = match->u.kernel.match->name;
    return !strcmp(name, "gta3xlwifi_raw_uid") ||
           !strcmp(name, "gta3xlwifi_raw_appid") ||
           !strcmp(name, "gta3xlwifi_owner_skip") ||
           !strcmp(name, "gta3xlwifi_non_loopback") ||
           !strcmp(name, "gta3xlwifi_bad_iif") ||
           !strcmp(name, "gta3xlwifi_ingress_discard");
}
static bool socket_target_safe(const struct xt_entry_target *target)
{
    const char *name = target->u.kernel.target->name;
    if (!strcmp(name, XT_ERROR_TARGET))
        return true; /* Chain-label/terminal ERROR can only DROP, never steal. */
    if (strcmp(name, XT_STANDARD_TARGET))
        return false;
    /* Core translation already checked jump offsets/loop freedom. Restrict
     * verdicts to non-consuming ACCEPT/DROP/RETURN or validated chain jumps.
     */
    return ((const struct xt_standard_target *)target)->verdict >= 0 ||
           ((const struct xt_standard_target *)target)->verdict == XT_RETURN ||
           ((const struct xt_standard_target *)target)->verdict == -NF_ACCEPT - 1 ||
           ((const struct xt_standard_target *)target)->verdict == -NF_DROP - 1;
}
int gta3xlwifi_socket_rules4(const char *name, const struct xt_table_info *info)
{
    struct ipt_entry *entry;
    struct xt_entry_match *match;
    if (strcmp(name, GTA3XLWIFI_SOCKET_TABLE))
        return 0;
    xt_entry_foreach(entry, info->entries, info->size) {
        xt_ematch_foreach(match, entry)
            if (!socket_match_safe(match))
                return -EINVAL;
        if (!socket_target_safe(ipt_get_target(entry)))
            return -EINVAL;
    }
    return 0;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_rules4);
int gta3xlwifi_socket_rules6(const char *name, const struct xt_table_info *info)
{
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
    struct ip6t_entry *entry;
    struct xt_entry_match *match;
    if (strcmp(name, GTA3XLWIFI_SOCKET_TABLE))
        return 0;
    xt_entry_foreach(entry, info->entries, info->size) {
        xt_ematch_foreach(match, entry)
            if (!socket_match_safe(match))
                return -EINVAL;
        if (!socket_target_safe(ip6t_get_target(entry)))
            return -EINVAL;
    }
    return 0;
#else
    return strcmp(name, GTA3XLWIFI_SOCKET_TABLE) ? 0 : -EOPNOTSUPP;
#endif
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_rules6);
static int __net_init socket_tables_net_init(struct net *net)
{
    struct socket_tables *tables = net_generic(net, socket_tables_id);
    struct ipt_replace *v4;
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
    struct ip6t_replace *v6;
#endif
    v4 = ipt_alloc_initial_table(&socket_table4);
    if (!v4)
        return -ENOMEM;
    ((struct ipt_standard *)v4->entries)[0].target.verdict = -NF_DROP - 1;
    ((struct ipt_standard *)v4->entries)[1].target.verdict = -NF_DROP - 1;
    tables->v4 = ipt_register_table(net, &socket_table4, v4);
    kfree(v4);
    if (IS_ERR(tables->v4)) {
        int result = PTR_ERR(tables->v4);
        tables->v4 = NULL;
        return result;
    }
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
    v6 = ip6t_alloc_initial_table(&socket_table6);
    if (!v6) {
        ipt_unregister_table(net, tables->v4);
        tables->v4 = NULL;
        return -ENOMEM;
    }
    ((struct ip6t_standard *)v6->entries)[0].target.verdict = -NF_DROP - 1;
    ((struct ip6t_standard *)v6->entries)[1].target.verdict = -NF_DROP - 1;
    tables->v6 = ip6t_register_table(net, &socket_table6, v6);
    kfree(v6);
    if (IS_ERR(tables->v6)) {
        int result = PTR_ERR(tables->v6);
        tables->v6 = NULL;
        ipt_unregister_table(net, tables->v4);
        tables->v4 = NULL;
        return result;
    }
#endif
    return 0;
}
static void __net_exit socket_tables_net_exit(struct net *net)
{
    struct socket_tables *tables = net_generic(net, socket_tables_id);
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
    if (tables->v6)
        ip6t_unregister_table(net, tables->v6);
#endif
    if (tables->v4)
        ipt_unregister_table(net, tables->v4);
    tables->v4 = tables->v6 = NULL;
}
static struct pernet_operations socket_tables_ops = {
    .id = &socket_tables_id, .size = sizeof(struct socket_tables),
    .init = socket_tables_net_init, .exit = socket_tables_net_exit,
};
static int __init socket_tables_init(void)
{
    /* Intentionally no xt_hook_link()/NF hook registration. */
    int result = register_pernet_subsys(&socket_tables_ops);
    if (!result)
        smp_store_release(&socket_tables_registered, true);
    return result;
}
/* qtaguid is bool. Initialize after both ip_tables modules registered their
 * standard/ERROR targets, rather than relying on net/ directory link order. */
late_initcall(socket_tables_init);
/* A capability for this exact primitive only. Both families and the per-netns
 * late registration must be real; no packet hook/backend-ready claim is made.
 */
u32 gta3xlwifi_socket_tables_features(void)
{
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
    return smp_load_acquire(&socket_tables_registered) ?
        (GTA3XLWIFI_UID_CAP_SOCKET_TABLES | gta3xlwifi_ingress_features()) : 0;
#else
    return 0;
#endif
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_tables_features);
struct socket_uid_snapshot {
    const struct sk_buff *skb;
    u32 uid;
    bool system_dns, output;
};
static DEFINE_PER_CPU(struct socket_uid_snapshot, socket_uid_context);
bool gta3xlwifi_socket_context_uid(const struct sk_buff *skb, u32 *uid)
{
    struct socket_uid_snapshot *context;
    bool found;
    if (!skb || !uid)
        return false;
    context = get_cpu_ptr(&socket_uid_context);
    found = context->skb == skb;
    if (found)
        *uid = context->uid;
    put_cpu_ptr(&socket_uid_context);
    return found;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_context_uid);
bool gta3xlwifi_socket_context_packet(const struct sk_buff *skb, bool *dns, bool *output)
{
    struct socket_uid_snapshot *context;
    bool found;
    if (!skb || !dns || !output)
        return false;
    context = get_cpu_ptr(&socket_uid_context);
    found = context->skb == skb;
    if (found) {
        *dns = context->system_dns;
        *output = context->output;
    }
    put_cpu_ptr(&socket_uid_context);
    return found;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_context_packet);
int gta3xlwifi_socket_table_policy_meta(struct sock *sk, struct sk_buff *skb,
                                       bool output, u32 uid_snapshot, bool system_dns)
{
    struct socket_tables *tables;
    struct xt_table *table;
    struct nf_hook_state state = {};
    struct sock *saved_sk;
    struct socket_uid_snapshot *context, previous;
    unsigned int verdict, offset;
    int result = 0;
    if (!sk || !skb || !sk_fullsock(sk) ||
        (sk->sk_family != AF_INET && sk->sk_family != AF_INET6))
        return 0;
    /* Selected socket stages have L3 at or before data, as modern cgroup skb
     * evaluation does. Reject inconsistent header metadata before mutation.
     */
    if (!smp_load_acquire(&socket_tables_registered))
        return -EPERM;
    if (skb_network_header(skb) > skb->data)
        return -EPERM;
    offset = skb->data - skb_network_header(skb);
    if (offset > skb_headroom(skb))
        return -EPERM;
    rcu_read_lock();
    if (gta3xlwifi_netpolicy_held()) {
        result = -EPERM;
        goto out;
    }
    state.net = sock_net(sk);
    tables = net_generic(state.net, socket_tables_id);
    /* Choose packet family (IPv4-mapped AF_INET6 sockets can carry IPv4). */
    if (skb->protocol == htons(ETH_P_IP)) {
        state.pf = NFPROTO_IPV4;
        table = tables->v4;
    } else if (skb->protocol == htons(ETH_P_IPV6)) {
        state.pf = NFPROTO_IPV6;
        table = tables->v6;
    } else {
        result = -EPERM;
        goto out;
    }
    if (!table || skb_headlen(skb) + offset <
            (state.pf == NFPROTO_IPV4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr)) ||
        (state.pf == NFPROTO_IPV4 && ip_hdrlen(skb) < sizeof(struct iphdr))) {
        result = -EPERM;
        goto out;
    }
    state.hook = output ? NF_INET_LOCAL_OUT : NF_INET_LOCAL_IN;
    state.in = output ? NULL : skb->dev;
    state.out = output ? skb->dev : NULL;
    state.sk = sk;
    /* Bottom halves/preemption stay disabled across the entire synchronous
     * read-only evaluation, including nested ipt_do_table. A nested evaluation
     * saves/restores the prior context, and pointer identity isolates clones.
     */
    local_bh_disable();
    context = this_cpu_ptr(&socket_uid_context);
    previous = *context;
    context->skb = skb;
    context->uid = uid_snapshot == 65534 ? 0 : uid_snapshot;
    context->system_dns = system_dns;
    context->output = output;
    saved_sk = skb->sk;
    skb->sk = sk;
    __skb_push(skb, offset);
    if (state.pf == NFPROTO_IPV4)
        verdict = ipt_do_table(skb, &state, table);
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
    else
        verdict = ip6t_do_table(skb, &state, table);
#else
    else
        verdict = NF_DROP;
#endif
    __skb_pull(skb, offset);
    skb->sk = saved_sk;
    *context = previous;
    local_bh_enable();
    if (verdict != NF_ACCEPT)
        result = -EPERM;
out:
    rcu_read_unlock();
    return result;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_table_policy_meta);
/* No tag query is invented by these compatibility entry points. Only actual
 * socket hooks call policy_meta with their authoritative system-DNS sample. */
int gta3xlwifi_socket_table_policy_uid(struct sock *sk, struct sk_buff *skb,
                                      bool output, u32 uid_snapshot)
{
    return gta3xlwifi_socket_table_policy_meta(sk, skb, output, uid_snapshot, false);
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_table_policy_uid);
int gta3xlwifi_socket_table_policy(struct sock *sk, struct sk_buff *skb, bool output)
{
    struct net *net;
    u32 uid;
    int result;
    if (!sk || !skb || !sk_fullsock(sk) ||
        (sk->sk_family != AF_INET && sk->sk_family != AF_INET6))
        return 0;
    rcu_read_lock();
    if (gta3xlwifi_netpolicy_held()) {
        result = -EPERM;
        goto out;
    }
    net = sock_net(sk);
    uid = from_kuid_munged(net->user_ns, sock_net_uid(net, sk));
    result = gta3xlwifi_socket_table_policy_uid(sk, skb, output, uid);
out:
    rcu_read_unlock();
    return result;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_table_policy);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Private default-DROP socket-stage tables; no automatic packet hooks");
