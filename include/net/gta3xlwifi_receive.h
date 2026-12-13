/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NET_GTA3XLWIFI_RECEIVE_H
#define _NET_GTA3XLWIFI_RECEIVE_H
#include <linux/types.h>
struct sock;
struct sk_buff;
#ifdef CONFIG_NETFILTER_XT_MATCH_QTAGUID
/* Called at original socket-filter receive stage, with caller-protected actual
 * receiving socket and current device. Does not change skb socket/owner/data.
 * Implements shared held gate + actual LNA only, not full UID/VPN/IIF/accounting.
 */
int gta3xlwifi_receive_policy(struct sock *sk, struct sk_buff *skb);
u32 gta3xlwifi_receive_features(void);
/* Post-routing, pre-fragmentation actual full socket; borrowed skb is unchanged.
 * Caller owns the skb and must consume it on rejection. LNA/gate only. */
int gta3xlwifi_egress_policy(struct sock *sk, struct sk_buff *skb);
u32 gta3xlwifi_egress_features(void);
#else
static inline int gta3xlwifi_receive_policy(struct sock *sk, struct sk_buff *skb)
{
    return 0;
}
static inline int gta3xlwifi_egress_policy(struct sock *sk, struct sk_buff *skb)
{
    return 0;
}
#endif
#endif
