/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NET_GTA3XLWIFI_LOOPBACK_H
#define _NET_GTA3XLWIFI_LOOPBACK_H
#include <linux/types.h>
struct net;
struct gta3xlwifi_packet;
/* Caller holds actual full-socket policy RCU/drain section, after CLAT bypass,
 * before DNS LNA exception. Checks/metrics are READ_ONLY ENABLED in this product.
 */
bool gta3xlwifi_loopback_blocked(struct net *net, u32 ifindex, u32 sender_uid,
                                 const struct gta3xlwifi_packet *packet);
u32 gta3xlwifi_loopback_features(void);
/* Only called by authenticated lease owner under netpolicy_lock. */
long gta3xlwifi_loopback_ioctl(unsigned int cmd, unsigned long arg);
#endif
