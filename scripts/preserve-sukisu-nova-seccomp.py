#!/usr/bin/env python3
"""Keep the SukiSU-Nova builtin manager in seccomp filter mode.

Run after SukiSU-Nova's kernel/setup.sh has linked KernelSU/kernel into the
kernel tree and before the kernel is compiled.

Usage: preserve-sukisu-nova-seccomp.py /path/to/KernelSU/kernel/hook/lsm_hook.c
"""
import sys
from pathlib import Path

HELPER = r'''
/* Allow the manager process to issue reboot(2) without turning off its
 * seccomp filter. The filter itself stays in SECCOMP_MODE_FILTER. */
struct notification;

struct ksu_action_cache {
    DECLARE_BITMAP(allow_native, SECCOMP_ARCH_NATIVE_NR);
#ifdef SECCOMP_ARCH_COMPAT
    DECLARE_BITMAP(allow_compat, SECCOMP_ARCH_COMPAT_NR);
#endif
};

struct ksu_seccomp_filter {
    refcount_t refs;
    refcount_t users;
    bool log;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    bool wait_killable_recv;
#endif
    struct ksu_action_cache cache;
    struct ksu_seccomp_filter *prev;
    struct bpf_prog *prog;
    struct notification *notif;
    struct mutex notify_lock;
    wait_queue_head_t wqh;
};

static void ksu_allow_reboot_in_seccomp(struct ksu_seccomp_filter *filter)
{
    if (!filter)
        return;

    if (__NR_reboot >= 0 && __NR_reboot < SECCOMP_ARCH_NATIVE_NR)
        set_bit(__NR_reboot, filter->cache.allow_native);
#ifdef SECCOMP_ARCH_COMPAT
    if (__NR_reboot >= 0 && __NR_reboot < SECCOMP_ARCH_COMPAT_NR)
        set_bit(__NR_reboot, filter->cache.allow_compat);
#endif
}
'''

INCLUDES = '''#include <linux/version.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/spinlock.h>

'''

OLD = '''        disable_seccomp();
        pr_info("install fd for manager: %d\\n", '''

NEW = '''        if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {
            spin_lock_irq(&current->sighand->siglock);
            ksu_allow_reboot_in_seccomp((struct ksu_seccomp_filter *)current->seccomp.filter);
            spin_unlock_irq(&current->sighand->siglock);
        }
        pr_info("install fd for manager: %d\\n", '''


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: preserve-sukisu-nova-seccomp.py <path/to/lsm_hook.c>")
        return 2

    path = Path(sys.argv[1])
    source = path.read_text(encoding="utf-8")

    if "ksu_allow_reboot_in_seccomp" in source:
        print("Seccomp filter preserve patch already applied")
        return 0

    count = source.count(OLD)
    if count == 0:
        print("No legacy manager seccomp branches found; keeping existing upstream seccomp logic")
        return 0
    if count != 3:
        print(f"Expected 3 manager disable_seccomp branches, found {count}")
        return 1

    source = INCLUDES + HELPER + "\n" + source.replace(OLD, NEW)
    path.write_text(source, encoding="utf-8", newline="\n")
    print("Preserved seccomp filter for the SukiSU-Nova manager process")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
