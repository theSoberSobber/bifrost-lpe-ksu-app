# bifrost-lpe-ksu-app

Android app (armeabi-v7a) that runs the **Mali Bifrost CVE-2022-38181 GPU LPE**
from inside an app process and, once it has uid 0 + SELinux permissive, loads a
**KernelSU LKM** with `finit_module` — with an optional **run at boot** mode.

Everything is temporary (RAM only); nothing is written to vendor or block
devices. The exploit source is in `app/src/main/cpp/`; the KernelSU 4.x LKM
source is in `ksu/`.

Target class: arm64 Android 11 kernel 4.9.269, 32-bit (armeabi-v7a) userspace,
Mali Bifrost r25p0, locked bootloader. Build offsets in
`app/src/main/cpp/exploit.c` are for one such build (KASLR off).

## How it works

* `libbifrostlpe.so` = `exploit.c` (the CVE-2022-38181 exploit, ported from the
  FireTV "Raven" PoC) + `loader.c` (JNI).
* `MainActivity` → `LoadService` (foreground service) extracts `assets/ksud`
  and `assets/kernelsu.ko` to the app's files dir and calls
  `NativeLoader.runGpuPoc(ksud, ko)` on a worker thread.
* The exploit sets `selinux_enforcing = 0` and patches
  `sel_read_handle_unknown` with shellcode that does:
  1. `commit_creds(prepare_kernel_cred(NULL))` — a freshly allocated cred with
     uid 0, full caps and `u:r:kernel:s0` (do **not** pass the static
     `init_cred` to `commit_creds`: `exit_creds()` drops both `cred` and
     `real_cred`, so each triggering thread leaks one reference and the kernel
     eventually panics in `put_cred_rcu`);
  2. **clears the current thread's seccomp filter**
     (`TIF_SECCOMP` bit, `seccomp.mode = 0`, `seccomp.filter = NULL`).

  Step 2 is required because zygote-spawned app processes run under the
  Android seccomp blacklist, which blocks `init_module` / `delete_module` /
  `mount` / `reboot`. Reading `/sys/fs/selinux/reject_unknown` triggers the
  shellcode.
* `loader.c` then installs `/data/adb/ksud` (a small 32-bit `ksud`/`su` shim;
  the official Manager is arm64-only and the official `ksud` needs `linker64`)
  and calls `finit_module(fd, "allow_shell=1", 0)`.
* KernelSU's `sucompat` hook then makes `execve("/system/bin/su")` work:
  `adb shell /system/bin/su -c id` → `uid=0(root)`.
* `BootReceiver` (BOOT_COMPLETED) restarts `LoadService` when the "Run at boot"
  checkbox is enabled (pref `run_at_boot` in `shared_prefs/bifrostlpe.xml`).
  Launch the app once after install so the package leaves the stopped state.

## Build

```bash
export ANDROID_HOME=$HOME/Android/Sdk
./gradlew :app:assembleDebug
# -> app/build/outputs/apk/debug/app-debug.apk (also in prebuilt/)
```

NDK 28.2 (`abiFilters armeabi-v7a`), minSdk 30, targetSdk 33.

## Install & use

```bash
adb install -r prebuilt/bifrost-lpe-debug.apk
# open "Bifrost PoC" and tap "Run exploit + load KernelSU"
# or trigger it from adb:
adb shell am start -n com.pavit.bifrostlpe/.MainActivity --ez autorun true

# after ~10-40 s:
adb shell getenforce                    # Permissive
adb shell '/system/bin/su -c "id; getenforce"'
# uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
# Permissive
```

Run at boot: tick "Run at boot" (or set the pref), then reboot; the app's boot
receiver runs the loader automatically. Check `adb logcat -s BifrostLPE`.

## Notes

* The exploit runs in the app's own process; if it hits a fatal ioctl error the
  process exits (relaunch the app).
* The patched `sel_read_handle_unknown` stays live after the exploit: any
  process that reads `/sys/fs/selinux/reject_unknown` becomes uid 0 with
  `u:r:kernel:s0`. The shellcode allocates a fresh cred per trigger, so
  repeated triggers are safe and the kernel stays stable.
* Do **not** `rmmod kernelsu` on this kernel (it panics in `free_module()`'s
  sysfs teardown); reboot instead.
* The official KernelSU Manager APK cannot run on this 32-bit userspace
  (arm64-only native libs), so the app does not depend on it; `allow_shell=1`
  is passed to the module so the shell uid can use `su`.

## Reliability notes

* The freed pages come from the shared Mali device pool; another GPU context
  can steal them (especially right after boot). The exploit validates candidate
  page tables (flags 0x443 + physical address < 4 GB) and, if the write stage
  missed (`getuid() != 0`), retries the trigger automatically.
* A boot-started run waits 45 s after `BOOT_COMPLETED` so the system is idle
  before running the exploit. Manual runs do not wait.
* If a run fails (e.g. the process is killed by seccomp because the exploit
  didn't reach the shellcode), tap the button again or reboot.

## KernelSU: what is bundled and how to use it

This app is the **loader and minimal su provider**; no KernelSU Manager fork is
needed for it to work:

* `assets/kernelsu.ko` — a KernelSU LKM (v16, late-load) built with the KSU4K
  4.x port (syscall hooks via the `sys_enter` tracepoint + dispatcher slots in
  `sys_call_table` / `compat_sys_call_table`, `sucompat`, driver fd via the
  reboot magic). Source: `ksu/kernel/`, `ksu/uapi/`, `ksu/patch_ko.py`.
* `assets/ksud` — a small 32-bit `ksud`/`su` shim (`ksu/test/mini_ksud.c`),
  installed to `/data/adb/ksud` (KernelSU's `KSUD_PATH`). It exists because
  the official KernelSU Manager APK ships arm64-only native libs and the
  official `ksud` builds either need `linker64` (android) or are the
  non-Android CLI without `su` (musl). On a 32-bit-userspace device the shim
  is what makes `su` work.
* `loader.c` loads the module with
  `finit_module(fd, "allow_shell=1", 0)` after the exploit has given the app
  process uid 0, SELinux permissive and a cleared seccomp filter (the Android
  app seccomp blacklist otherwise kills `init_module`/`finit_module`).

### Using `su`

```bash
adb shell '/system/bin/su -c "id; getenforce"'
# uid=0(root) gid=0(root) groups=0(root) context=u:r:shell:s0
# Permissive
adb shell /data/local/tmp/ksu_probe      # optional: driver fd + GET_INFO
```

`allow_shell=1` lets uid 2000 (shell) use `su`. The kernel's `sucompat` hook
redirects `execve("/system/bin/su")` to `/data/adb/ksud` after applying the
root profile (uid 0 + caps); `/system/bin/su` does not need to exist on disk.

### Official KernelSU Manager

On devices with a **64-bit userspace** you can install the official KernelSU
Manager (`me.weishu.kernelsu`) and use it to manage the loaded module (the LKM
is a normal KernelSU late-load module; `GET_INFO` reports version 16, flags
LKM|LATE_LOAD). On 32-bit-userspace devices the Manager cannot run (no 32-bit
native libs), which is why this app includes the `mini_ksud` shim instead.
No custom Manager build is required for the flow described here.

### Rebuilding the LKM for another kernel

The bundled `kernelsu.ko` is built for an arm64 4.9 kernel with
`CONFIG_THREAD_INFO_IN_TASK`, `CONFIG_MODVERSIONS=y`, `CONFIG_TRACEPOINTS=y`,
`CONFIG_FTRACE_SYSCALLS=y` and `CONFIG_COMPAT=y` (no `CONFIG_KPROBES`). For a
different 4.9 kernel:

1. Extract the kernel image and rebuild a symbol ELF with `vmlinux-to-elf`
   (kallsyms are embedded in the image; `/proc/kallsyms` is zeroed to shell).
2. Build the module against a 4.9 tree matching the target's arm64 backports:
   ```bash
   make -C <kernel-tree> O=<build-dir> ARCH=arm64 \
        CROSS_COMPILE=aarch64-linux-gnu- CC=aarch64-linux-gnu-clang \
        KCFLAGS="-fno-stack-protector -Wno-macro-redefined" \
        M=$PWD/ksu/kernel CONFIG_KSU=m CONFIG_KSU4K=y modules
   ```
3. Resolve the non-exported kernel symbols the module references:
   ```bash
   python3 ksu/patch_ko.py ksu/kernel/kernelsu.ko vmlinux.elf ksu/kernelsu_patched.ko
   ```
4. Replace `app/src/main/assets/kernelsu.ko` and rebuild the APK.
5. The exploit offsets in `app/src/main/cpp/exploit.c` (`select_offset()`) are
   for one specific 4.9.269 build (KASLR disabled); a different kernel needs
   its own `selinux_enforcing`, `sel_read_handle_unknown`,
   `prepare_kernel_cred` and `commit_creds` offsets.

### Credits / licenses

KernelSU (GPL-2.0) by tiann and the KSU4K 4.x port by xiaowu152; the
CVE-2022-38181 exploit is based on the public Mali Bifrost PoC (Man Yue Mo /
Project Zero) and the FireTV "Raven" port. KernelSU and Linux kernel code in
`ksu/` are GPL-2.0 (see `ksu/kernel/LICENSE`).

## CI / releases

`.github/workflows/build.yml` builds the debug APK on push/PR, uploads it as a
workflow artifact and publishes a GitHub Release with the APK when a `v*` tag
is pushed.

## Signing

* By default the debug build is signed with the standard Android debug keystore
  and the release build is unsigned (the workflow builds and publishes the debug
  APK).
* For a signed release build, place a keystore and `keystore.properties`
  (`storePassword`, `keyAlias`, `keyPassword`) plus `bundl.jks` in the project
  root; both `assembleRelease` and `assembleDebug` then use that keystore.
  These files are git-ignored and never committed here.
