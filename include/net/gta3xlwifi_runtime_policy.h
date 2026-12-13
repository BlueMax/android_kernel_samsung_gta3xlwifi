/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _NET_GTA3XLWIFI_RUNTIME_POLICY_H
#define _NET_GTA3XLWIFI_RUNTIME_POLICY_H
#include <linux/types.h>
#include <uapi/linux/netfilter/gta3xlwifi_runtime_policy.h>
u32 gta3xlwifi_runtime_features(void);
u32 gta3xlwifi_runtime_loopback_flags(void);
bool gta3xlwifi_runtime_lna_needs_check(u32 uid);
bool gta3xlwifi_runtime_configured(void);
void gta3xlwifi_runtime_invalidate(void);
long gta3xlwifi_runtime_ioctl(unsigned int cmd,unsigned long arg);
#endif
