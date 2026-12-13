// SPDX-License-Identifier: GPL-2.0
/* Exact selected A17 relative-L3 parser, not general IPv6 extension traversal. */
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <net/gta3xlwifi_packet.h>

static bool gta3xlwifi_packet_read(const struct sk_buff *skb, unsigned int offset,
                                  void *output, unsigned int length)
{
    if (skb_copy_bits(skb, skb_network_offset(skb) + (int)offset, output, length)) {
        memset(output, 0, length);
        return false;
    }
    return true;
}
bool gta3xlwifi_parse_packet(const struct sk_buff *skb, struct gta3xlwifi_packet *packet)
{
    u8 protocol = 0, l4_offset = 0;
    struct { u8 protocol, length; } extension;
    if (!packet)
        return false;
    memset(packet, 0, sizeof(*packet));
    if (!skb)
        return false;
    if (skb->protocol == htons(ETH_P_IP)) {
        packet->ip_version = 4;
        packet->saddr.s6_addr32[2] = htonl(0xffff);
        gta3xlwifi_packet_read(skb, offsetof(struct iphdr, saddr),
                               &packet->saddr.s6_addr32[3], 4);
        packet->daddr.s6_addr32[2] = htonl(0xffff);
        gta3xlwifi_packet_read(skb, offsetof(struct iphdr, daddr),
                               &packet->daddr.s6_addr32[3], 4);
        gta3xlwifi_packet_read(skb, offsetof(struct iphdr, protocol), &protocol, 1);
        gta3xlwifi_packet_read(skb, 0, &l4_offset, 1);
        if (l4_offset < 0x45 || l4_offset > 0x4f)
            return false;
        l4_offset = (l4_offset & 0x0f) * 4;
    } else if (skb->protocol == htons(ETH_P_IPV6)) {
        packet->ip_version = 6;
        gta3xlwifi_packet_read(skb, offsetof(struct ipv6hdr, saddr), &packet->saddr, 16);
        gta3xlwifi_packet_read(skb, offsetof(struct ipv6hdr, daddr), &packet->daddr, 16);
        gta3xlwifi_packet_read(skb, offsetof(struct ipv6hdr, nexthdr), &protocol, 1);
        l4_offset = sizeof(struct ipv6hdr);
        if (protocol == IPPROTO_HOPOPTS || protocol == IPPROTO_DSTOPTS) {
            if (gta3xlwifi_packet_read(skb, l4_offset, &extension, sizeof(extension))) {
                protocol = extension.protocol;
                l4_offset += (extension.length + 1) * 8; /* A17 u8 wrapping. */
            }
        }
    } else {
        return false;
    }
    packet->ip_proto = protocol;
    switch (protocol) {
    case IPPROTO_TCP:
        gta3xlwifi_packet_read(skb, l4_offset + 13, &packet->tcp_flags, 1);
        /* fall through */
    case IPPROTO_DCCP:
    case IPPROTO_UDP:
    case IPPROTO_UDPLITE:
    case IPPROTO_SCTP:
        gta3xlwifi_packet_read(skb, l4_offset, &packet->sport, 2);
        gta3xlwifi_packet_read(skb, l4_offset + 2, &packet->dport, 2);
        break;
    case IPPROTO_ICMP:
    case IPPROTO_ICMPV6:
        gta3xlwifi_packet_read(skb, l4_offset, (char *)&packet->sport + 1, 1);
        gta3xlwifi_packet_read(skb, l4_offset + 1, (char *)&packet->dport + 1, 1);
        break;
    }
    return true;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_parse_packet);
MODULE_LICENSE("GPL");
