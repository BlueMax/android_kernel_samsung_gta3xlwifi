/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NET_GTA3XLWIFI_SOCKET_TABLES_H
#define _NET_GTA3XLWIFI_SOCKET_TABLES_H
#include <linux/types.h>
#include <uapi/linux/netfilter/gta3xlwifi_socket_tables.h>
struct net;
struct sock;
struct sk_buff;
struct xt_table_info;
#define GTA3XLWIFI_SOCKET_TABLE "g24sock"
#ifdef CONFIG_NETFILTER_XT_MATCH_QTAGUID
/* Real registered IPv4+IPv6 snapshot-safe evaluator, not global readiness. */
u32 gta3xlwifi_socket_tables_features(void);
/* Only the private table is constrained. Other table behavior is unchanged. */
int gta3xlwifi_socket_rules4(const char *name, const struct xt_table_info *info);
int gta3xlwifi_socket_rules6(const char *name, const struct xt_table_info *info);
/* begin:1 holds owner mutex,0 foreign table,-errno no change allowed.
 * Rule helper processes may write only while the real privileged lease is held.
 * end must be paired on all paths and before releasing the xt table lock.
 */
int gta3xlwifi_socket_update_begin(const char *name);
void gta3xlwifi_socket_update_end(int held);
/* Explicit evaluation only; there are NO global NF hooks for this table.
 * This API does not free/steal skb, alter ownership, or publish readiness.
 * Used by the isolated actual socket hooks. Complete policy/transactions and
 * global backend readiness remain separate requirements.
 */
/* Per-evaluation UID snapshot. Outside the exact active skb this returns false;
 * raw/metered matching keeps its original live-UID semantics. */
/* Exact-skb immutable DNS/direction metadata from the actual socket tag query.
 * Output arguments are unchanged when no matching evaluation exists. */
bool gta3xlwifi_socket_context_packet(const struct sk_buff *skb, bool *dns, bool *output);
u32 gta3xlwifi_ingress_features(void);
int gta3xlwifi_socket_table_policy_meta(struct sock *sk, struct sk_buff *skb,
                                       bool output, u32 uid_snapshot, bool system_dns);
bool gta3xlwifi_socket_context_uid(const struct sk_buff *skb, u32 *uid);
int gta3xlwifi_socket_table_policy_uid(struct sock *sk, struct sk_buff *skb,
                                      bool output, u32 uid_snapshot);
int gta3xlwifi_socket_table_policy(struct sock *sk, struct sk_buff *skb, bool output);
#else
static inline bool gta3xlwifi_socket_context_packet(const struct sk_buff*s,bool*d,bool*o){return false;}
static inline u32 gta3xlwifi_socket_tables_features(void){return 0;}
static inline bool gta3xlwifi_socket_context_uid(const struct sk_buff*s,u32*u){return false;}
static inline int gta3xlwifi_socket_rules4(const char *n,const struct xt_table_info*i){return 0;}
static inline int gta3xlwifi_socket_rules6(const char *n,const struct xt_table_info*i){return 0;}
static inline int gta3xlwifi_socket_update_begin(const char*n){return 0;}
static inline void gta3xlwifi_socket_update_end(int h){}
#endif
#endif
