// SPDX-License-Identifier: GPL-2.0
/* Real leased A17 runtime selection and canonical legacy blocked UID image.
 * No BPF objects, automatic feature disabling or global readiness declaration.
 */
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <net/gta3xlwifi_uid_permissions.h>
#include <net/gta3xlwifi_runtime_policy.h>
struct runtime_image { u64 revision;u32 flags,count;u32 uids[]; };
static struct runtime_image __rcu *runtime_current;
static bool runtime_lease_configured;
u32 gta3xlwifi_runtime_features(void)
{
#if defined(CONFIG_INET) && defined(CONFIG_IPV6)
    return GTA3XLWIFI_UID_CAP_RUNTIME_POLICY;
#else
    return 0;
#endif
}
EXPORT_SYMBOL_GPL(gta3xlwifi_runtime_features);
bool gta3xlwifi_runtime_configured(void) { return READ_ONCE(runtime_lease_configured); }
EXPORT_SYMBOL_GPL(gta3xlwifi_runtime_configured);
void gta3xlwifi_runtime_invalidate(void) { WRITE_ONCE(runtime_lease_configured,false); }
EXPORT_SYMBOL_GPL(gta3xlwifi_runtime_invalidate);
static bool runtime_contains(const struct runtime_image *image,u32 uid)
{
    u32 low=0,high=image?image->count:0;
    while(low<high){u32 middle=low+(high-low)/2;
        if(image->uids[middle]==uid)return true;
        if(image->uids[middle]<uid)low=middle+1;else high=middle;
    }
    return false;
}
u32 gta3xlwifi_runtime_loopback_flags(void)
{
    const struct runtime_image *image;u32 flags;
    rcu_read_lock();image=rcu_dereference(runtime_current);
    /* Unconfigured traffic cannot be released. Preserve the original guarded
     * enabled/enabled primitive for direct callers until an explicit SET.
     */
    flags=image?image->flags:GTA3XLWIFI_RUNTIME_FLAG_MASK;
    rcu_read_unlock();return flags&3U;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_runtime_loopback_flags);
bool gta3xlwifi_runtime_lna_needs_check(u32 uid)
{
    const struct runtime_image *image;bool result;u32 flags;
    rcu_read_lock();image=rcu_dereference(runtime_current);
    flags=image?image->flags:GTA3XLWIFI_RUNTIME_FLAG_MASK;
    if(flags&GTA3XLWIFI_RUNTIME_PERMISSION_PROPAGATION)
        result=uid!=0&&uid!=1000&&!(gta3xlwifi_uid_permissions(uid)&1U);
    else result=uid%100000U>=10000U&&runtime_contains(image,uid);
    rcu_read_unlock();return result;
}
EXPORT_SYMBOL_GPL(gta3xlwifi_runtime_lna_needs_check);
static long runtime_set(const struct gta3xlwifi_runtime_transfer *t)
{
    struct runtime_image *next,*old;u64 previous;u32 i;long result=0;
    size_t bytes=t->count*sizeof(u32);
    if(!t->revision)return -EINVAL;
    next=vzalloc(sizeof(*next)+bytes);if(!next)return -ENOMEM;
    next->revision=t->revision;next->flags=t->flags;next->count=t->count;
    if(bytes&&copy_from_user(next->uids,(void __user *)(unsigned long)t->entries,bytes)){result=-EFAULT;goto fail;}
    for(i=0;i<next->count;++i)if(next->uids[i]>0x7fffffffU||(i&&next->uids[i-1]>=next->uids[i])){result=-EINVAL;goto fail;}
    old=rcu_dereference_protected(runtime_current,1); /* authenticated owner mutex */
    previous=old?old->revision:0;
    if(old&&next->revision==previous&&next->flags==old->flags&&next->count==old->count&&
       !memcmp(next->uids,old->uids,bytes)){
        WRITE_ONCE(runtime_lease_configured,true);goto fail;
    }
    if(previous==~(u64)0){result=-EOVERFLOW;goto fail;}
    if(next->revision!=previous+1){result=-ESTALE;goto fail;}
    rcu_assign_pointer(runtime_current,next);synchronize_rcu();vfree(old);
    WRITE_ONCE(runtime_lease_configured,true);
    return 0; /* No fallible acknowledgement copy after real publication. */
fail:
    vfree(next);return result;
}
static long runtime_get(struct gta3xlwifi_runtime_transfer *t,void __user *argument)
{
    const struct runtime_image *image=rcu_dereference_protected(runtime_current,1);
    u32 capacity=t->count;u64 expected=t->revision;
    t->revision=image?image->revision:0;t->flags=image?image->flags:0;
    t->count=image?image->count:0;
    t->status=gta3xlwifi_runtime_configured()?GTA3XLWIFI_RUNTIME_CONFIGURED:0;
    if(capacity){
        if(!expected||expected!=t->revision)return -ESTALE;
        if(capacity<t->count){if(copy_to_user(argument,t,sizeof(*t)))return -EFAULT;return -ENOSPC;}
        if(image&&image->count&&copy_to_user((void __user *)(unsigned long)t->entries,image->uids,image->count*sizeof(u32)))return -EFAULT;
    }
    return copy_to_user(argument,t,sizeof(*t))?-EFAULT:0;
}
long gta3xlwifi_runtime_ioctl(unsigned int cmd,unsigned long arg)
{
    struct gta3xlwifi_runtime_transfer t;void __user *argument=(void __user *)arg;
    BUILD_BUG_ON(sizeof(t)!=32);
    if(cmd!=GTA3XLWIFI_RUNTIME_GET&&cmd!=GTA3XLWIFI_RUNTIME_SET)return -ENOTTY;
    if(!arg||copy_from_user(&t,argument,sizeof(t)))return -EFAULT;
    if(t.version!=GTA3XLWIFI_RUNTIME_VERSION||t.count>GTA3XLWIFI_RUNTIME_MAX_BLOCKED_UIDS||
       (!!t.count!=!!t.entries)||t.status||(t.flags&~GTA3XLWIFI_RUNTIME_FLAG_MASK))return -EINVAL;
    if(!gta3xlwifi_runtime_features())return -EOPNOTSUPP;
    if(cmd==GTA3XLWIFI_RUNTIME_SET)return runtime_set(&t);
    if(t.flags)return -EINVAL;
    return runtime_get(&t,argument);
}
EXPORT_SYMBOL_GPL(gta3xlwifi_runtime_ioctl);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Explicit A17 runtime loopback and migrated/legacy LNA modes under owner lease");
