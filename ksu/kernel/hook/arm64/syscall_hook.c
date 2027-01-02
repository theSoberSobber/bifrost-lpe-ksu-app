#ifdef __aarch64__
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0)

#include "../syscall_hook.h"

#include <linux/kallsyms.h>
#include <linux/mutex.h>
#include <asm/cacheflush.h>
#include "infra/symbol_resolver.h"
#include "../patch_memory.h"
#include "arch.h"
#include "klog.h" // IWYU pragma: keep

syscall_fn_t *ksu_syscall_table = NULL;
int ksu_dispatcher_nr = -1;

// Hook registration table — read with READ_ONCE from tracepoint/dispatcher
// context, written with WRITE_ONCE from init/exit context.
static ksu_syscall_hook_fn syscall_hooks[__NR_syscalls];

// Track all hooked syscall entries for restoration.
// Protected by hooked_entries_lock.
struct syscall_hook_entry {
    int nr;
    syscall_fn_t orig;
};

static DEFINE_MUTEX(hooked_entries_lock);
static struct syscall_hook_entry hooked_entries[16];
static int hooked_count = 0;

static int patch_syscall_table(int nr, syscall_fn_t fn)
{
    if (ksu_syscall_table == NULL)
        return -ENOENT;
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;

    pr_info("patch syscall %d, 0x%lx -> 0x%lx\n", nr, (unsigned long)READ_ONCE(ksu_syscall_table[nr]),
            (unsigned long)fn);

    if (ksu_patch_text(&ksu_syscall_table[nr], &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("patch syscall %d failed\n", nr);
        return -EIO;
    }

    return 0;
}

// Direct syscall table patching: overwrite syscall_table[nr] with fn,
// save original to *old, and record for restoration at module exit.
void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    if (ksu_syscall_table == NULL)
        return;
    if (nr < 0 || nr >= __NR_syscalls) {
        pr_info("invalid nr: %d\n", nr);
        return;
    }

    mutex_lock(&hooked_entries_lock);

    syscall_fn_t orig = READ_ONCE(ksu_syscall_table[nr]);
    if (old)
        *old = orig;

    // Record for later restoration
    int i;
    bool found = false;
    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            found = true;
            break;
        }
    }
    if (!found) {
        if (hooked_count < ARRAY_SIZE(hooked_entries)) {
            hooked_entries[hooked_count].nr = nr;
            hooked_entries[hooked_count].orig = orig;
            hooked_count++;
        } else {
            pr_warn("hooked_entries full, cannot track syscall %d for restoration\n", nr);
        }
    }

    patch_syscall_table(nr, fn);

    mutex_unlock(&hooked_entries_lock);
}

// Restore syscall_table[nr] to its original value and remove from tracking list.
void ksu_syscall_table_unhook(int nr)
{
    int i;

    if (ksu_syscall_table == NULL)
        return;
    if (nr < 0 || nr >= __NR_syscalls)
        return;

    mutex_lock(&hooked_entries_lock);

    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr) {
            patch_syscall_table(nr, hooked_entries[i].orig);
            // Remove entry by swapping with last
            hooked_entries[i] = hooked_entries[--hooked_count];
            mutex_unlock(&hooked_entries_lock);
            pr_info("unhooked syscall %d\n", nr);
            return;
        }
    }

    mutex_unlock(&hooked_entries_lock);
    pr_warn("syscall %d not found in hooked entries\n", nr);
}

static int __init ksu_find_ni_syscall_slots(int *out_slots, int max_slots)
{
    unsigned long ni_syscall;
    int i, count = 0;

    if (!ksu_syscall_table || max_slots <= 0)
        return 0;

    ni_syscall = (unsigned long)ksu_resolve_symbol_for_functable_hook("__arm64_sys_ni_syscall");

    pr_info("sys_ni_syscall: 0x%lx\n", ni_syscall);

    if (!ni_syscall)
        return 0;

    for (i = 0; i < __NR_syscalls && count < max_slots; i++) {
        if ((unsigned long)ksu_syscall_table[i] == ni_syscall) {
            out_slots[count++] = i;
            pr_info("ni_syscall %d: %d\n", count, i);
        }
    }

    return count;
}

// Unified dispatcher: reads original NR from x8, dispatches to handler.
// Validates that syscallno matches our dispatcher slot (i.e. we redirected it),
// otherwise it's a spurious call — return -ENOSYS.
static long __nocfi ksu_syscall_dispatcher(const struct pt_regs *regs)
{
    if (regs->syscallno != ksu_dispatcher_nr)
        return -ENOSYS;

    int orig_nr = (int)PT_REGS_ORIG_SYSCALL(regs);

    if (regs->syscallno == orig_nr)
        return -ENOSYS;

    // Restore registers to original state before dispatching
    ((struct pt_regs *)regs)->syscallno = orig_nr;
    PT_REGS_ORIG_SYSCALL((struct pt_regs *)regs) = orig_nr;

    if (likely(orig_nr >= 0 && orig_nr < __NR_syscalls)) {
        ksu_syscall_hook_fn fn = READ_ONCE(syscall_hooks[orig_nr]);
        if (likely(fn))
            return fn(orig_nr, regs);
    }

    return -ENOSYS;
}

// Register a handler into the dispatcher's routing table.
// Does not modify the syscall table — the dispatcher slot is shared by all hooks.
int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    if (READ_ONCE(syscall_hooks[nr])) {
        pr_warn("syscall hook for nr=%d already registered, skip\n", nr);
        return -EEXIST;
    }
    WRITE_ONCE(syscall_hooks[nr], fn);
    pr_info("registered syscall hook for nr=%d\n", nr);
    return 0;
}

// Remove a handler from the dispatcher's routing table.
// The syscall table is not touched — only the dispatcher stops routing this nr.
void ksu_unregister_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return;
    WRITE_ONCE(syscall_hooks[nr], NULL);
    pr_info("unregistered syscall hook for nr=%d\n", nr);
}

bool ksu_has_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return false;
    return READ_ONCE(syscall_hooks[nr]) != NULL;
}

void __init ksu_syscall_hook_init(void)
{
    int ni_slot;

    memset(syscall_hooks, 0, sizeof(syscall_hooks));

    ksu_syscall_table = (syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("sys_call_table");
    pr_info("sys_call_table=0x%lx", (unsigned long)ksu_syscall_table);

    if (!ksu_syscall_table)
        return;

    // Find one ni_syscall slot for the dispatcher
    if (ksu_find_ni_syscall_slots(&ni_slot, 1) < 1) {
        pr_err("failed to find ni_syscall slot for dispatcher\n");
        return;
    }

    ksu_dispatcher_nr = ni_slot;
    ksu_syscall_table_hook(ksu_dispatcher_nr, (syscall_fn_t)ksu_syscall_dispatcher, NULL);
    pr_info("dispatcher installed at slot %d\n", ksu_dispatcher_nr);
}

void __exit ksu_syscall_hook_exit(void)
{
    int i;

    if (!ksu_syscall_table)
        goto clear_state;

    // First, restore all patched syscall table entries while the dispatcher
    // and hook table are still intact, so in-flight syscalls see valid state.
    mutex_lock(&hooked_entries_lock);
    for (i = 0; i < hooked_count; i++) {
        int nr = hooked_entries[i].nr;
        syscall_fn_t orig = hooked_entries[i].orig;

        pr_info("restore syscall %d to 0x%lx\n", nr, (unsigned long)orig);
        if (ksu_patch_text(&ksu_syscall_table[nr], &orig, sizeof(orig), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
            pr_err("restore syscall %d failed\n", nr);
        }
    }
    hooked_count = 0;
    mutex_unlock(&hooked_entries_lock);

clear_state:
    // Now that the syscall table is restored, clear internal state.
    // At this point the tracepoint is already unregistered and synchronized
    // (done by ksu_syscall_hook_manager_exit before calling us), so no new
    // dispatches will occur.
    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    ksu_dispatcher_nr = -1;

    pr_info("all syscall hooks restored\n");
}

#else /* LINUX_VERSION_CODE < 4.17: legacy arm64 syscall ABI (args in registers, compat table) */

#include "../syscall_hook.h"

#include <linux/kallsyms.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/compat.h>
#include <linux/ptrace.h>
#include <asm/cacheflush.h>
#include <asm/unistd.h>
#include "infra/symbol_resolver.h"
#include "../patch_memory.h"
#include "arch.h"
#include "klog.h" // IWYU pragma: keep

typedef long (*ksu_sys_fn6)(unsigned long, unsigned long, unsigned long,
                            unsigned long, unsigned long, unsigned long);

syscall_fn_t *ksu_syscall_table = NULL;
static void * const *ksu_compat_table = NULL;
int ksu_dispatcher_nr = -1;
int ksu_compat_dispatcher_nr = -1;

static ksu_syscall_hook_fn syscall_hooks[__NR_syscalls];

struct syscall_hook_entry {
    int nr;
    void *orig;
    int compat;
};

static DEFINE_MUTEX(hooked_entries_lock);
static struct syscall_hook_entry hooked_entries[16];
static int hooked_count = 0;

/* ARM EABI (32-bit) syscall numbers <-> native arm64 numbers */
int ksu_compat_to_native_nr(int cnr)
{
    switch (cnr) {
    case 3:   return __NR_read;
    case 11:  return __NR_execve;
    case 387: return __NR_execveat;
    case 208: return __NR_setresuid;   /* setresuid32 */
    case 164: return __NR_setresuid;   /* old setresuid */
    case 327: return __NR_newfstatat;  /* fstatat64 */
    case 197: return __NR_fstat;       /* fstat64 */
    case 334: return __NR_faccessat;
    case 88:  return __NR_reboot;
    default:  return -1;
    }
}

static int ksu_native_to_compat_nr(int nr)
{
    switch (nr) {
    case __NR_read:       return 3;
    case __NR_execve:     return 11;
    case __NR_execveat:   return 387;
    case __NR_setresuid:  return 208;
    case __NR_newfstatat: return 327;
    case __NR_fstat:      return 197;
    case __NR_faccessat:  return 334;
    case __NR_reboot:     return 88;
    default:              return -1;
    }
}

static int patch_table_entry(void * const *table, int nr, void *fn)
{
    if (!table || nr < 0)
        return -ENOENT;
    pr_info("patch syscall %d, 0x%lx -> 0x%lx\n", nr,
            (unsigned long)READ_ONCE(table[nr]), (unsigned long)fn);
    if (ksu_patch_text((void *)&table[nr], &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE)) {
        pr_err("patch syscall %d failed\n", nr);
        return -EIO;
    }
    return 0;
}

long ksu_call_orig_syscall(int nr, const struct pt_regs *regs)
{
    void *fn;
    ksu_sys_fn6 f;

    if (is_compat_task()) {
        int cnr = ksu_native_to_compat_nr(nr);
        if (cnr < 0 || !ksu_compat_table || cnr >= __NR_compat_syscalls)
            return -ENOSYS;
        fn = READ_ONCE(ksu_compat_table[cnr]);
    } else {
        if (nr < 0 || nr >= __NR_syscalls || !ksu_syscall_table)
            return -ENOSYS;
        fn = READ_ONCE(ksu_syscall_table[nr]);
    }
    f = (ksu_sys_fn6)fn;
    return f(regs->regs[0], regs->regs[1], regs->regs[2],
             regs->regs[3], regs->regs[4], regs->regs[5]);
}

void ksu_syscall_table_hook(int nr, syscall_fn_t fn, syscall_fn_t *old)
{
    void *orig;
    int i;
    bool found = false;

    if (!ksu_syscall_table || nr < 0 || nr >= __NR_syscalls) {
        pr_info("invalid nr: %d\n", nr);
        return;
    }

    mutex_lock(&hooked_entries_lock);
    orig = (void *)READ_ONCE(ksu_syscall_table[nr]);
    if (old)
        *old = (syscall_fn_t)orig;

    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr && !hooked_entries[i].compat) {
            found = true;
            break;
        }
    }
    if (!found) {
        if (hooked_count < ARRAY_SIZE(hooked_entries)) {
            hooked_entries[hooked_count].nr = nr;
            hooked_entries[hooked_count].orig = orig;
            hooked_entries[hooked_count].compat = 0;
            hooked_count++;
        } else {
            pr_warn("hooked_entries full, cannot track syscall %d\n", nr);
        }
    }
    patch_table_entry((void * const *)ksu_syscall_table, nr, (void *)fn);
    mutex_unlock(&hooked_entries_lock);
}

void ksu_syscall_table_unhook(int nr)
{
    int i;

    if (!ksu_syscall_table || nr < 0 || nr >= __NR_syscalls)
        return;

    mutex_lock(&hooked_entries_lock);
    for (i = 0; i < hooked_count; i++) {
        if (hooked_entries[i].nr == nr && !hooked_entries[i].compat) {
            patch_table_entry((void * const *)ksu_syscall_table, nr, hooked_entries[i].orig);
            hooked_entries[i] = hooked_entries[--hooked_count];
            mutex_unlock(&hooked_entries_lock);
            pr_info("unhooked syscall %d\n", nr);
            return;
        }
    }
    mutex_unlock(&hooked_entries_lock);
    pr_warn("syscall %d not found in hooked entries\n", nr);
}

/* Unified dispatchers. The entry code calls the table slot with the syscall
 * arguments in x0..x5; the original syscall number was stashed in regs[8] by
 * the sys_enter tracepoint handler. */
static long __nocfi ksu_syscall_dispatcher(unsigned long a0, unsigned long a1,
                                           unsigned long a2, unsigned long a3,
                                           unsigned long a4, unsigned long a5)
{
    struct pt_regs *real = current_pt_regs();
    int orig_nr = (int)real->regs[8];
    struct pt_regs regs;
    ksu_syscall_hook_fn fn;

    /* Restore the real syscall number (the tracepoint handler replaced it
     * with the dispatcher slot). */
    real->syscallno = orig_nr;

    if (orig_nr < 0 || orig_nr >= __NR_syscalls)
        return -ENOSYS;

    memcpy(&regs, real, sizeof(regs));
    regs.regs[0] = a0; regs.regs[1] = a1; regs.regs[2] = a2;
    regs.regs[3] = a3; regs.regs[4] = a4; regs.regs[5] = a5;
    regs.syscallno = orig_nr;
    regs.orig_x0 = a0;

    fn = READ_ONCE(syscall_hooks[orig_nr]);
    if (likely(fn))
        return fn(orig_nr, &regs);
    /* Spurious call to the dispatcher slot itself: do not recurse. */
    if (orig_nr == ksu_dispatcher_nr)
        return -ENOSYS;
    /* No hook registered: execute the original syscall. */
    return ksu_call_orig_syscall(orig_nr, &regs);
}

static long __nocfi ksu_compat_syscall_dispatcher(unsigned long a0, unsigned long a1,
                                                  unsigned long a2, unsigned long a3,
                                                  unsigned long a4, unsigned long a5)
{
    struct pt_regs *real = current_pt_regs();
    /* The tracepoint handler packed the original compat nr into the upper
     * 32 bits of syscallno; the low 32 bits are the compat dispatcher slot. */
    u64 packed = real->syscallno;
    int cnr = (int)(packed >> 32);
    int nr = ksu_compat_to_native_nr(cnr);
    struct pt_regs regs;
    ksu_syscall_hook_fn fn;

    /* Restore the original compat syscall number on the real pt_regs. */
    real->syscallno = (u32)cnr;

    if (nr < 0 || nr >= __NR_syscalls)
        return -ENOSYS;

    memcpy(&regs, real, sizeof(regs));
    regs.regs[0] = a0; regs.regs[1] = a1; regs.regs[2] = a2;
    regs.regs[3] = a3; regs.regs[4] = a4; regs.regs[5] = a5;
    regs.syscallno = nr;
    regs.orig_x0 = a0;

    fn = READ_ONCE(syscall_hooks[nr]);
    if (likely(fn))
        return fn(nr, &regs);
    /* No hook registered: execute the original compat syscall. */
    return ksu_call_orig_syscall(nr, &regs);
}

int ksu_register_syscall_hook(int nr, ksu_syscall_hook_fn fn)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return -EINVAL;
    if (READ_ONCE(syscall_hooks[nr])) {
        pr_warn("syscall hook for nr=%d already registered, skip\n", nr);
        return -EEXIST;
    }
    WRITE_ONCE(syscall_hooks[nr], fn);
    pr_info("registered syscall hook for nr=%d\n", nr);
    return 0;
}

void ksu_unregister_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return;
    WRITE_ONCE(syscall_hooks[nr], NULL);
    pr_info("unregistered syscall hook for nr=%d\n", nr);
}

bool ksu_has_syscall_hook(int nr)
{
    if (nr < 0 || nr >= __NR_syscalls)
        return false;
    return READ_ONCE(syscall_hooks[nr]) != NULL;
}

static void *orig_native_ni = NULL;
static void *orig_compat_ni = NULL;

static int find_ni_slot(void * const *table, int max, unsigned long ni)
{
    int i;
    for (i = 0; i < max; i++) {
        if ((unsigned long)READ_ONCE(table[i]) == ni)
            return i;
    }
    return -1;
}

void __init ksu_syscall_hook_init(void)
{
    unsigned long ni;
    int slot;

    memset(syscall_hooks, 0, sizeof(syscall_hooks));

    ksu_syscall_table = (syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("sys_call_table");
    ksu_compat_table = (void * const *)ksu_resolve_symbol_for_functable_hook("compat_sys_call_table");
    ni = (unsigned long)ksu_resolve_symbol_for_functable_hook("sys_ni_syscall");

    pr_info("sys_call_table=0x%lx compat_sys_call_table=0x%lx sys_ni_syscall=0x%lx",
            (unsigned long)ksu_syscall_table, (unsigned long)ksu_compat_table, ni);

    if (ksu_syscall_table && ni) {
        slot = find_ni_slot((void * const *)ksu_syscall_table, __NR_syscalls, ni);
        if (slot >= 0) {
            ksu_dispatcher_nr = slot;
            orig_native_ni = (void *)READ_ONCE(ksu_syscall_table[slot]);
            patch_table_entry((void * const *)ksu_syscall_table, slot, (void *)ksu_syscall_dispatcher);
            pr_info("native dispatcher installed at slot %d\n", ksu_dispatcher_nr);
        } else {
            pr_err("failed to find native ni_syscall slot\n");
        }
    }

    if (ksu_compat_table && ni) {
        slot = find_ni_slot(ksu_compat_table, __NR_compat_syscalls, ni);
        if (slot >= 0) {
            ksu_compat_dispatcher_nr = slot;
            orig_compat_ni = (void *)READ_ONCE(ksu_compat_table[slot]);
            patch_table_entry(ksu_compat_table, slot, (void *)ksu_compat_syscall_dispatcher);
            pr_info("compat dispatcher installed at slot %d\n", ksu_compat_dispatcher_nr);
        } else {
            pr_err("failed to find compat ni_syscall slot\n");
        }
    }
}

void __exit ksu_syscall_hook_exit(void)
{
    int i;

    mutex_lock(&hooked_entries_lock);
    for (i = 0; i < hooked_count; i++) {
        void * const *tbl = hooked_entries[i].compat ? ksu_compat_table : (void * const *)ksu_syscall_table;
        pr_info("restore syscall %d to 0x%lx\n", hooked_entries[i].nr, (unsigned long)hooked_entries[i].orig);
        patch_table_entry(tbl, hooked_entries[i].nr, hooked_entries[i].orig);
    }
    hooked_count = 0;
    mutex_unlock(&hooked_entries_lock);

    if (ksu_compat_table && ksu_compat_dispatcher_nr >= 0)
        patch_table_entry(ksu_compat_table, ksu_compat_dispatcher_nr, orig_compat_ni);
    if (ksu_syscall_table && ksu_dispatcher_nr >= 0)
        patch_table_entry((void * const *)ksu_syscall_table, ksu_dispatcher_nr, orig_native_ni);
    memset(syscall_hooks, 0, sizeof(syscall_hooks));
    ksu_dispatcher_nr = -1;
    ksu_compat_dispatcher_nr = -1;
    pr_info("all syscall hooks restored\n");
}

#endif /* LINUX_VERSION_CODE >= 4.17 */
#endif /* __aarch64__ */

