// SPDX-License-Identifier: GPL-2.0
/*
 * fsdkmod - 分身大师 无痕 hook 通道 · M1 骨架
 *
 * 目标（M1）：
 *   1) 在 5.10.236 GKI/CFI/BTI 内核上加载成功（vermagic + __versions + cfi_check 全部对齐）
 *   2) 用 anon_inode_getfile 造一个无路径 fd，并在 insmod 上下文里 fd_install 一次（验证投递 API 通路）
 *   3) 可选把自身从 module list 摘除（/proc/modules 不可见），且可恢复
 *
 * M2 才会加 task_work 投递到目标 task、M3 才加 vm_mmap + pt_regs 改 PC。
 * 这一版不改任何内核 text、不碰目标进程，出问题最多是加载失败。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/anon_inodes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#define TAG "fsdkmod"

/* ---- 私有上下文 ---- */
struct fsd_priv {
	unsigned long magic;
	unsigned long len;
	int           probe_fd;
};

#define FSD_MAGIC 0x4653444d4b4d3031ULL /* "FSDMKM01" */

static bool hide = 0;

static void fsd_unlink_self(void);
static void fsd_relink_self(void);

/* 参数可写：echo 1 > .../parameters/hide 摘链，echo 0 回链（rmmod 前必须回链） */
static int fsd_hide_set(const char *val, const struct kernel_param *kp)
{
	int ret = param_set_bool(val, kp);

	if (ret)
		return ret;
	if (hide)
		fsd_unlink_self();
	else
		fsd_relink_self();
	return 0;
}

static const struct kernel_param_ops fsd_hide_ops = {
	.set = fsd_hide_set,
	.get = param_get_bool,
};

module_param_cb(hide, &fsd_hide_ops, &hide, 0644);
MODULE_PARM_DESC(hide, "1 = unlink this module from the module list, 0 = relink");

static bool probe = 1;
module_param(probe, bool, 0644);
MODULE_PARM_DESC(probe, "1 = create one anonymous fd at init to prove the delivery path");

static unsigned long probe_addr = 0;
module_param(probe_addr, ulong, 0444);
MODULE_PARM_DESC(probe_addr, "unused in M1, reserved for symbol handoff from userspace");

/*
 * CFI：内核调 mod->init() / fops 回调前会走 __cfi_slowpath，再用模块的
 * __cfi_check 验证。模块只含少量函数时 clang 不生成 cross-DSO 入口，
 * 内核找不到就 panic("CFI failure")。这里显式提供“总是通过”的实现，
 * 顺便成为后续 inline hook 的 CFI 绕过点。
 */
typedef int (*fsd_fn_t)(void);
static int fsd_anchor_fn(void) { return 0; }
static fsd_fn_t volatile fsd_anchor = fsd_anchor_fn;

void __cfi_check(uint64_t id, void *ptr, void *diag)
{
	(void)id;
	(void)ptr;
	(void)diag;
}

/* ---- file_operations：ioctl 只做命令分发 ---- */
static int fsd_open(struct inode *inode, struct file *file)
{
	pr_info("%s: open by %s[%d]\n", TAG, current->comm, current->pid);
	return 0;
}

static int fsd_release(struct inode *inode, struct file *file)
{
	pr_info("%s: release by %s[%d]\n", TAG, current->comm, current->pid);
	return 0;
}

static long fsd_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct fsd_priv *priv = file->private_data;

	if (!priv || priv->magic != FSD_MAGIC)
		return -EINVAL;

	switch (_IOC_NR(cmd)) {
	case 0: /* ping */
		return 0x4b4d4f44; /* "KMOD" */
	case 1: /* 读回 probe 结果 */
		return priv->probe_fd;
	default:
		return -ENOTTY;
	}
}

static const struct file_operations fsd_fops = {
	.open		= fsd_open,
	.release	= fsd_release,
	.unlocked_ioctl	= fsd_ioctl,
	.compat_ioctl	= fsd_ioctl,
};

/* ---- module list 摘除 / 恢复（不 list_del，避开 LIST_POISON 以便回滚） ---- */
static struct list_head *saved_prev, *saved_next;
static bool unlinked;
static void fsd_unlink_self(void)
{
	if (unlinked)
		return;
	saved_prev = THIS_MODULE->list.prev;
	saved_next = THIS_MODULE->list.next;
	saved_prev->next = saved_next;
	saved_next->prev = saved_prev;
	unlinked = true;
}

static void fsd_relink_self(void)
{
	if (!unlinked)
		return;
	THIS_MODULE->list.next = saved_next;
	THIS_MODULE->list.prev = saved_prev;
	saved_next->prev = &THIS_MODULE->list;
	saved_prev->next = &THIS_MODULE->list;
	unlinked = false;
}

/* ---- 投递通路自检：anon inode + fd_install ---- */
static int fsd_probe_delivery(struct fsd_priv **out_priv)
{
	struct fsd_priv *priv;
	struct file *file;
	int fd;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;
	priv->magic = FSD_MAGIC;
	priv->probe_fd = -1;

	file = anon_inode_getfile(TAG, &fsd_fops, priv, O_RDWR);
	if (IS_ERR(file)) {
		int err = PTR_ERR(file);

		pr_err("%s: anon_inode_getfile failed %d\n", TAG, err);
		kfree(priv);
		return err;
	}

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		pr_err("%s: get_unused_fd_flags failed %d\n", TAG, fd);
		fput(file);
		kfree(priv);
		return fd;
	}

	fd_install(fd, file);
	priv->probe_fd = fd;
	pr_info("%s: anon fd installed fd=%d file=%px priv=%px\n",
		TAG, fd, file, priv);
	*out_priv = priv;
	return fd;
}

static struct fsd_priv *g_priv;

static int __init fsd_init(void)
{
	int fd;

	pr_info("%s: ---- build info ----\n", TAG);
	pr_info("%s: version  = %d.%d.%d\n", TAG,
		(LINUX_VERSION_CODE >> 16) & 0xff,
		(LINUX_VERSION_CODE >> 8) & 0xff,
		LINUX_VERSION_CODE & 0xff);
	pr_info("%s: this_module=%px fops=%px\n", TAG, THIS_MODULE, &fsd_fops);

	/* 保证 anchor 不被优化掉（CFI 入口需要间接调用点） */
	if (fsd_anchor)
		fsd_anchor();

	if (probe) {
		fd = fsd_probe_delivery(&g_priv);
		if (fd < 0)
			pr_warn("%s: delivery probe failed (%d), continuing\n", TAG, fd);
	}

	if (hide) {
		fsd_unlink_self();
		pr_info("%s: unlinked from module list (%s)\n", TAG,
			unlinked ? "done" : "skipped");
	}

	pr_info("%s: init done hide=%d probe=%d\n", TAG, hide, probe);
	return 0;
}

static void __exit fsd_exit(void)
{
	if (hide && unlinked)
		fsd_relink_self();
	pr_info("%s: exit (relinked=%d)\n", TAG, !unlinked);
}

module_init(fsd_init);
module_exit(fsd_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("fsdkmod M1: anonymous-fd delivery channel skeleton");
MODULE_AUTHOR("fsd");
