// SPDX-License-Identifier: GPL-2.0
/* Real bounded global interface counters, as the A17 global iface_stats_map.
 * Existing qtaguid/proc/vendor counters are untouched. No automatic hook/rule
 * installation, BPF objects or whole-network readiness is provided here.
 */
#include <linux/errno.h>
#include <linux/hash.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/notifier.h>
#include <net/net_namespace.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <net/gta3xlwifi_receive.h>
#include <linux/skbuff.h>
#include <linux/sort.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <net/gta3xlwifi_iface_stats.h>
#define IFACE_HASH_BITS 11
#define IFACE_BUCKETS (1U << IFACE_HASH_BITS)
struct iface_counter {
    u32 next, ifindex;
    u64 rx_packets,rx_bytes,tx_packets,tx_bytes;
};
static DEFINE_SPINLOCK(iface_lock);
/* Index+1 links, no allocation in packet context and no external pointers. */
static u32 iface_heads[IFACE_BUCKETS],iface_count;
static struct iface_counter iface_rows[GTA3XLWIFI_IFACE_STATS_MAX];
static u64 iface_lost_updates,iface_sequence;
/* Truthful primitive availability only. Both actual output paths are compiled
 * in this product and source/call relocations are audited. No producer rules,
 * UID/tag accounting, selected-image compatibility or global Ready is implied.
 */
u32 gta3xlwifi_iface_egress_features(void)
{
#if defined(CONFIG_INET) && defined(CONFIG_IPV6)
    return GTA3XLWIFI_UID_CAP_IFACE_DROP_UNDO;
#else
    return 0;
#endif
}
EXPORT_SYMBOL_GPL(gta3xlwifi_iface_egress_features);
static void iface_amount(const struct sk_buff *skb,u64 *packets,u64 *bytes)
{
    /* EXACT A17 interface XT program's explicit KVER_4_9 arithmetic. This is
     * not a claim that the real4.4 kernel is5.x or that it loaded a BPF program.
     * UID/tag accounting uses different modern GSO semantics and is separate.
     */
    const int mtu=1500;
    u64 p=1,b=skb->len;
    if(b>mtu){
        int overhead=(skb->protocol==htons(ETH_P_IPV6)?sizeof(struct ipv6hdr):sizeof(struct iphdr))+32;
        int mss=mtu-overhead;
        u64 payload=b-overhead;
        p=(payload+mss-1)/mss;b=overhead*p+payload;
    }
    *packets=p;*bytes=b;
}
void gta3xlwifi_iface_lost(void)
{
    spin_lock_bh(&iface_lock);
    if(iface_lost_updates!=~(u64)0)++iface_lost_updates;
    ++iface_sequence;
    spin_unlock_bh(&iface_lock);
}
EXPORT_SYMBOL_GPL(gta3xlwifi_iface_lost);
int gta3xlwifi_iface_account(const struct sk_buff *skb,u32 ifindex,bool output,bool undo)
{
    struct iface_counter *row=NULL;
    u32 bucket,index;
    u64 packets,bytes;
    if(!skb)return -EINVAL;
    iface_amount(skb,&packets,&bytes);
    if(undo){packets=-packets;bytes=-bytes;} /* Exact unsigned A17 UNDO. */
    bucket=hash_32(ifindex,IFACE_HASH_BITS);
    spin_lock_bh(&iface_lock);
    for(index=iface_heads[bucket];index;index=iface_rows[index-1].next)
        if(iface_rows[index-1].ifindex==ifindex){row=&iface_rows[index-1];break;}
    if(!row){
        if(iface_count==GTA3XLWIFI_IFACE_STATS_MAX){
            if(iface_lost_updates!=~(u64)0)++iface_lost_updates;
            ++iface_sequence;spin_unlock_bh(&iface_lock);return -ENOSPC;
        }
        row=&iface_rows[iface_count++];row->ifindex=ifindex;
        row->next=iface_heads[bucket];iface_heads[bucket]=iface_count;
    }
    if(output){row->tx_packets+=packets;row->tx_bytes+=bytes;}
    else{row->rx_packets+=packets;row->rx_bytes+=bytes;}
    ++iface_sequence;spin_unlock_bh(&iface_lock);return 0;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_iface_account);
static int iface_compare(const void *a,const void *b)
{
    const struct gta3xlwifi_iface_stats_entry *x=a,*y=b;
    return x->ifindex<y->ifindex?-1:x->ifindex>y->ifindex?1:0;
}
/* Names never live in userspace caches or depend on a daemon's lifetime.
 * Registration replays existing devices under RTNL. Retain removed ifindices;
 * an actual later register/rename for the same index replaces its current name.
 */
static DEFINE_SPINLOCK(iface_names_lock);
static struct gta3xlwifi_iface_name_entry iface_names_rows[GTA3XLWIFI_IFACE_STATS_MAX];
static u32 iface_names_count;
static u64 iface_names_lost,iface_names_sequence;
static bool iface_names_registered;
u32 gta3xlwifi_iface_names_features(void)
{
    return READ_ONCE(iface_names_registered)?GTA3XLWIFI_UID_CAP_IFACE_NAMES:0;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_iface_names_features);
static int iface_names_notify(struct notifier_block *block,unsigned long event,void *data)
{
    struct net_device *device=netdev_notifier_info_to_dev(data);
    struct gta3xlwifi_iface_name_entry *row=NULL;
    u32 i;
    (void)block;
    if((event!=NETDEV_REGISTER&&event!=NETDEV_CHANGENAME)||
       dev_net(device)!=&init_net)return NOTIFY_DONE;
    spin_lock_bh(&iface_names_lock);
    if(device->ifindex<=0||!device->name[0]||
       strnlen(device->name,IFNAMSIZ)==IFNAMSIZ){
        if(iface_names_lost!=~(u64)0)++iface_names_lost;
        ++iface_names_sequence;
        spin_unlock_bh(&iface_names_lock);return NOTIFY_DONE;
    }
    for(i=0;i<iface_names_count;++i)
        if(iface_names_rows[i].ifindex==(u32)device->ifindex){row=&iface_names_rows[i];break;}
    if(!row){
        if(iface_names_count==GTA3XLWIFI_IFACE_STATS_MAX){
            if(iface_names_lost!=~(u64)0)++iface_names_lost;
            ++iface_names_sequence;
            spin_unlock_bh(&iface_names_lock);return NOTIFY_DONE;
        }
        row=&iface_names_rows[iface_names_count++];row->ifindex=device->ifindex;
    }
    memset(row->name,0,sizeof(row->name));
    strlcpy(row->name,device->name,sizeof(row->name));
    ++iface_names_sequence;
    spin_unlock_bh(&iface_names_lock);return NOTIFY_DONE;
}
static struct notifier_block iface_names_notifier={.notifier_call=iface_names_notify};
static int __init iface_names_init(void)
{
    int result;
    BUILD_BUG_ON(sizeof(iface_names_rows[0].name)!=IFNAMSIZ);
    result=register_netdevice_notifier(&iface_names_notifier);
    if(!result)WRITE_ONCE(iface_names_registered,true);
    return result;
}
static void __exit iface_names_exit(void)
{
    WRITE_ONCE(iface_names_registered,false);
    unregister_netdevice_notifier(&iface_names_notifier);
}
module_init(iface_names_init);
module_exit(iface_names_exit);
static int iface_name_compare(const void *left,const void *right)
{
    const struct gta3xlwifi_iface_name_entry *a=left,*b=right;
    return a->ifindex<b->ifindex?-1:a->ifindex>b->ifindex?1:0;
}
static long iface_names_ioctl(unsigned long arg)
{
    struct gta3xlwifi_iface_names_transfer request,answer;
    struct gta3xlwifi_iface_name_entry *rows=NULL;
    int result=0;
    if(!arg)return -EFAULT;
    if(!(gta3xlwifi_iface_stats_features()&GTA3XLWIFI_UID_CAP_IFACE_NAMES))return -EOPNOTSUPP;
    if(copy_from_user(&request,(void __user *)arg,sizeof(request)))return -EFAULT;
    if(request.version!=GTA3XLWIFI_IFACE_NAMES_VERSION||
       request.count>GTA3XLWIFI_IFACE_STATS_MAX||
       (!!request.count!=!!request.entries)||request.lost_updates||request.update_sequence)return -EINVAL;
    if(request.count){rows=vzalloc(request.count*sizeof(*rows));if(!rows)return -ENOMEM;}
    answer=request;
    spin_lock_bh(&iface_names_lock);
    answer.count=iface_names_count;answer.lost_updates=iface_names_lost;
    answer.update_sequence=iface_names_sequence;
    if(request.count&&request.count<answer.count)result=-ENOSPC;
    else if(request.count)memcpy(rows,iface_names_rows,answer.count*sizeof(*rows));
    spin_unlock_bh(&iface_names_lock);
    if(!result&&request.count){
        sort(rows,answer.count,sizeof(*rows),iface_name_compare,NULL);
        if(copy_to_user((void __user *)(unsigned long)request.entries,rows,
                        answer.count*sizeof(*rows)))result=-EFAULT;
    }
    if(!result&&copy_to_user((void __user *)arg,&answer,sizeof(answer)))result=-EFAULT;
    vfree(rows);return result;
}
long gta3xlwifi_iface_stats_ioctl(unsigned int cmd,unsigned long arg)
{
    struct gta3xlwifi_iface_stats_transfer request,answer;
    struct gta3xlwifi_iface_stats_entry *rows=NULL;
    u32 i;
    int result=0;
    if(cmd==GTA3XLWIFI_IFACE_NAMES_GET)return iface_names_ioctl(arg);
    if(cmd!=GTA3XLWIFI_IFACE_STATS_GET)return -ENOTTY;
    if(!arg)return -EFAULT;
    if(!gta3xlwifi_iface_stats_features())return -EOPNOTSUPP;
    if(copy_from_user(&request,(void __user *)arg,sizeof(request)))return -EFAULT;
    if(request.version!=GTA3XLWIFI_IFACE_STATS_VERSION||
       request.count>GTA3XLWIFI_IFACE_STATS_MAX||
       (!!request.count!=!!request.entries)||request.lost_updates||request.update_sequence)return -EINVAL;
    if(request.count){rows=vzalloc(request.count*sizeof(*rows));if(!rows)return -ENOMEM;}
    answer=request;
    spin_lock_bh(&iface_lock);
    answer.count=iface_count;answer.lost_updates=iface_lost_updates;answer.update_sequence=iface_sequence;
    if(request.count&&request.count<iface_count)result=-ENOSPC;
    else if(request.count)for(i=0;i<iface_count;++i){
        rows[i].ifindex=iface_rows[i].ifindex;
        rows[i].rx_packets=iface_rows[i].rx_packets;rows[i].rx_bytes=iface_rows[i].rx_bytes;
        rows[i].tx_packets=iface_rows[i].tx_packets;rows[i].tx_bytes=iface_rows[i].tx_bytes;
    }
    spin_unlock_bh(&iface_lock);
    if(!result&&request.count){
        sort(rows,answer.count,sizeof(*rows),iface_compare,NULL);
        if(copy_to_user((void __user *)(unsigned long)request.entries,rows,answer.count*sizeof(*rows)))result=-EFAULT;
    }
    if(!result&&copy_to_user((void __user *)arg,&answer,sizeof(answer)))result=-EFAULT;
    vfree(rows);return result;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_iface_stats_ioctl);
/* The interface producer ran in mangle POSTROUTING. Match A17's correction
 * before returning any policy rejection; later output/fragmentation failures
 * are not policy DROP and must not trigger another correction. No skb mutation,
 * clamping, freeing or automatic producer rule installation is performed here.
 */
int gta3xlwifi_accounted_egress(struct sock *sk,struct sk_buff *skb)
{
    int result;
    rcu_read_lock();
    result=gta3xlwifi_egress_policy(sk,skb);
    if(result&&skb)
        gta3xlwifi_iface_account(skb,skb->dev?skb->dev->ifindex:0,true,true);
    rcu_read_unlock();
    return result;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_accounted_egress);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Real bounded interface counter snapshots; no automatic accounting hooks");
