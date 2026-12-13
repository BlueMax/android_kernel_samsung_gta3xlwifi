// SPDX-License-Identifier: GPL-2.0
/* Read-only A17 ingress predicates. Native compiler must put these after the
 * ordinary UID chains and within their system/owner-skip exemptions. No hooks,
 * rules, ownership image, frontend state or readiness is installed here.
 */
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/netfilter/x_tables.h>
#include <linux/string.h>
#include <linux/user_namespace.h>
#include <net/gta3xlwifi_packet.h>
#include <net/gta3xlwifi_socket_tables.h>
#include <uapi/linux/netfilter/gta3xlwifi_ingress.h>
static bool ingress_registered;
u32 gta3xlwifi_ingress_features(void)
{
    return READ_ONCE(ingress_registered) ? GTA3XLWIFI_UID_CAP_INGRESS_MATCHES : 0;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_ingress_features);
static bool ingress_context(const struct sk_buff *skb, const struct xt_action_param *par,
                            bool dns_exempt, u32 *ifindex)
{
    bool dns, output;
    if (!skb || !par || par->hooknum != NF_INET_LOCAL_IN ||
        !gta3xlwifi_socket_context_packet(skb, &dns, &output) || output ||
        (dns_exempt && dns))
        return false;
    *ifindex = par->in ? par->in->ifindex : 0;
    return *ifindex != 1;
}
static bool bad_iif_match(const struct sk_buff *skb, struct xt_action_param *par)
{
    const struct gta3xlwifi_bad_iif_match *info = par->matchinfo;
    u32 ifindex;
    return ingress_context(skb, par, true, &ifindex) &&
           (!info->allowed_ifindex || ifindex != info->allowed_ifindex);
}
static bool ingress_discard_match(const struct sk_buff *skb, struct xt_action_param *par)
{
    const struct gta3xlwifi_ingress_discard_match *info = par->matchinfo;
    struct gta3xlwifi_packet packet;
    u32 ifindex;
    if (!ingress_context(skb, par, false, &ifindex) ||
        ifindex == info->allowed_ifindex[0] || ifindex == info->allowed_ifindex[1])
        return false;
    /* L3 destination may be valid even when parsing L4 failed. Exact A17 parser
     * initializes every byte. Its relative-header backport already exists here;
     * do not fake the kernel version to disable this protection. */
    gta3xlwifi_parse_packet(skb, &packet);
    return packet.ip_version && !memcmp(&packet.daddr, info->daddr, 16);
}
static int ingress_check(const struct xt_mtchk_param *par)
{
    if (current_user_ns() != &init_user_ns ||
        strcmp(par->table, GTA3XLWIFI_SOCKET_TABLE) ||
        (par->family != NFPROTO_IPV4 && par->family != NFPROTO_IPV6))
        return -EINVAL;
    return 0;
}
static int bad_iif_check(const struct xt_mtchk_param *par)
{
    const struct gta3xlwifi_bad_iif_match *info = par->matchinfo;
    int result = ingress_check(par);
    return result ? result : info->reserved || info->allowed_ifindex > INT_MAX ? -EINVAL : 0;
}
static int ingress_discard_check(const struct xt_mtchk_param *par)
{
    const struct gta3xlwifi_ingress_discard_match *info = par->matchinfo;
    static const u8 zero[16];
    static const u8 mapped_zero[16] = {0,0,0,0,0,0,0,0,0,0,255,255,0,0,0,0};
    int result = ingress_check(par);
    if (result)
        return result;
    /* A17 relies on these unassigned addresses never being in its map. */
    return info->reserved || info->allowed_ifindex[0] > INT_MAX ||
           info->allowed_ifindex[1] > INT_MAX || !memcmp(info->daddr, zero, 16) ||
           !memcmp(info->daddr, mapped_zero, 16) ? -EINVAL : 0;
}
static struct xt_match ingress_matches[] __read_mostly = {
    {
        .name = GTA3XLWIFI_BAD_IIF_MATCH, .revision = 0, .family = NFPROTO_UNSPEC,
        .hooks = (1 << NF_INET_LOCAL_IN) | (1 << NF_INET_LOCAL_OUT),
        .match = bad_iif_match, .checkentry = bad_iif_check,
        .matchsize = sizeof(struct gta3xlwifi_bad_iif_match), .me = THIS_MODULE,
    }, {
        .name = GTA3XLWIFI_INGRESS_DISCARD_MATCH, .revision = 0, .family = NFPROTO_UNSPEC,
        .hooks = (1 << NF_INET_LOCAL_IN) | (1 << NF_INET_LOCAL_OUT),
        .match = ingress_discard_match, .checkentry = ingress_discard_check,
        .matchsize = sizeof(struct gta3xlwifi_ingress_discard_match), .me = THIS_MODULE,
    },
};
static int __init ingress_init(void)
{
    int result = xt_register_matches(ingress_matches, ARRAY_SIZE(ingress_matches));
    if (!result)
        WRITE_ONCE(ingress_registered, true);
    return result;
}
module_init(ingress_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Private socket ingress predicates; no automatic rules or hooks");
