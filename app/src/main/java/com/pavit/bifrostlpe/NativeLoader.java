package com.pavit.bifrostlpe;

public final class NativeLoader {
    static {
        System.loadLibrary("bifrostlpe");
    }

    private NativeLoader() {}

    /**
     * Runs the Mali Bifrost CVE-2022-38181 exploit and, on success (uid 0,
     * SELinux permissive, seccomp cleared), installs ksud and loads the
     * KernelSU module with finit_module(allow_shell=1).
     *
     * @return 0 on success, negative on failure
     */
    public static native int runGpuPoc(String ksudPath, String koPath);
}
