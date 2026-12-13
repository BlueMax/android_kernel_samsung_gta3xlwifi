/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NET_GTA3XLWIFI_UID_PERMISSIONS_H
#define _NET_GTA3XLWIFI_UID_PERMISSIONS_H
#include <linux/types.h>
#ifdef CONFIG_NETFILTER_XT_MATCH_QTAGUID
bool gta3xlwifi_netpolicy_held(void);
u32 gta3xlwifi_uid_permissions_features(void);
/* Called ONLY by authenticated owner ioctl dispatch under netpolicy_lock.
 * SET additionally requires the real shared gate held. No fd is exposed.
 */
long gta3xlwifi_uid_permissions_ioctl(unsigned int cmd, unsigned long arg);
u32 gta3xlwifi_uid_permissions(u32 uid);
int gta3xlwifi_uid_inet_create_check(void);
#else
static inline int gta3xlwifi_uid_inet_create_check(void) { return 0; }
#endif
#endif
