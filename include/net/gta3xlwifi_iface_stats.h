/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NET_GTA3XLWIFI_IFACE_STATS_H
#define _NET_GTA3XLWIFI_IFACE_STATS_H
#include <linux/types.h>
#include <uapi/linux/netfilter/gta3xlwifi_iface_stats.h>
struct sk_buff;
struct sock;
#ifdef CONFIG_NETFILTER_XT_MATCH_QTAGUID
/* Actual postrouting policy + interface DROP correction share one outer RCU
 * read section, so HOLD drains the correction as well as the policy decision.
 * Caller retains skb ownership and consumes it exactly once on rejection.
 */
int gta3xlwifi_accounted_egress(struct sock *sk,struct sk_buff *skb);
#else
static inline int gta3xlwifi_accounted_egress(struct sock *sk,struct sk_buff *skb)
{
    return 0;
}
#endif
u32 gta3xlwifi_iface_stats_features(void);
u32 gta3xlwifi_iface_names_features(void);
u32 gta3xlwifi_iface_egress_features(void);
int gta3xlwifi_iface_account(const struct sk_buff *skb,u32 ifindex,bool output,bool undo);
void gta3xlwifi_iface_lost(void);
long gta3xlwifi_iface_stats_ioctl(unsigned int cmd,unsigned long arg);
#endif
