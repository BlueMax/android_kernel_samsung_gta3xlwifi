// SPDX-License-Identifier: GPL-2.0
/* Dedicated tuple lookup, never qtaguid's INPUT-only skb lookup on OUTPUT.
 * Holds the original lookup reference while resolving request->listener and
 * reading creator metadata, then releases THAT original reference exactly once.
 */
#include <linux/module.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <net/inet_hashtables.h>
#include <net/inet6_hashtables.h>
#include <net/tcp.h>
#include <net/udp.h>
#include <net/gta3xlwifi_socket_peer.h>

bool gta3xlwifi_socket_peer_uid(struct net *net, int ifindex,
    const struct gta3xlwifi_socket_peer_tuple *tuple, u32 *uid)
{
    struct sock *original = NULL;
    struct sock *full;
    u32 found_uid;
    bool known;

    if (!net || !tuple || !uid || ifindex < 0)
        return false;
    switch (tuple->family) {
    case AF_INET:
        if (tuple->protocol == IPPROTO_TCP)
            original = inet_lookup(net, &tcp_hashinfo,
                tuple->address.v4.saddr, tuple->sport,
                tuple->address.v4.daddr, tuple->dport, ifindex);
        else if (tuple->protocol == IPPROTO_UDP)
            original = udp4_lib_lookup(net,
                tuple->address.v4.saddr, tuple->sport,
                tuple->address.v4.daddr, tuple->dport, ifindex);
        break;
#if IS_ENABLED(CONFIG_IPV6)
    case AF_INET6:
        if (tuple->protocol == IPPROTO_TCP)
            original = inet6_lookup(net, &tcp_hashinfo,
                &tuple->address.v6.saddr, tuple->sport,
                &tuple->address.v6.daddr, tuple->dport, ifindex);
        else if (tuple->protocol == IPPROTO_UDP)
            original = udp6_lib_lookup(net,
                &tuple->address.v6.saddr, tuple->sport,
                &tuple->address.v6.daddr, tuple->dport, ifindex);
        break;
#endif
    default:
        break;
    }
    if (!original)
        return false;
    /* A request socket holds its listener reference. Read before releasing the
     * request; do not put the borrowed listener or return a raw socket pointer.
     */
    full = sk_to_full_sk(original);
    known = gta3xlwifi_socket_creator_uid(full, &found_uid);
    sock_gen_put(original);
    if (known)
        *uid = found_uid;
    return known;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_socket_peer_uid);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Private referenced inet peer creator identity; no policy or readiness");
