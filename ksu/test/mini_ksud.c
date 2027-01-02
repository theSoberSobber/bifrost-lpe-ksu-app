/*
 * mini_ksud - minimal 32-bit KernelSU userspace shim for devices whose
 * userspace is 32-bit only (no linker64 for the official aarch64 ksud).
 *
 * Installed at KSUD_PATH (/data/adb/ksud). The kernel's sucompat hook
 * redirects execve("/system/bin/su") here and has already applied the root
 * profile (uid 0, caps) via escape_with_root_profile() before the exec.
 *
 * Implements the "su" interface used by ksud::root_shell():
 *   su [-c CMD] [-s SHELL] [-l] [-p] [-m] [-M] [-W] [user [args...]]
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

#define KSUD_VERSION "mini-ksud-3.3.2"

static const char *base_name(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static int is_su_invocation(const char *arg0)
{
    const char *b = base_name(arg0);
    return strcmp(arg0, "su") == 0 || strcmp(b, "su") == 0 ||
           (strlen(arg0) >= 3 && strcmp(arg0 + strlen(arg0) - 3, "/su") == 0);
}

/* The kernel installs a su-session driver fd (anon_inode:[ksu_driver_su])
 * after a successful exec into ksud. Claim it so it can be inherited by the
 * shell if needed (we keep it open, just clear CLOEXEC). */
static int claim_driver_fd(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -1;
    int found = -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        int fd;
        char path[64], link[256];
        ssize_t n;
        if (de->d_name[0] == '.')
            continue;
        fd = atoi(de->d_name);
        if (fd <= 2)
            continue;
        snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
        n = readlink(path, link, sizeof(link) - 1);
        if (n <= 0)
            continue;
        link[n] = '\0';
        if (strstr(link, "ksu_driver") != NULL) {
            int fl = fcntl(fd, F_GETFD);
            if (fl >= 0)
                fcntl(fd, F_SETFD, fl & ~FD_CLOEXEC);
            found = fd;
            break;
        }
    }
    closedir(d);
    return found;
}

static int su_main(int argc, char **argv)
{
    const char *shell = "/system/bin/sh";
    const char *cmd = NULL;
    int i = 1;
    int login = 0;

    claim_driver_fd();

    for (; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (a[0] != '-')
            break;
        if (strcmp(a, "-c") == 0 || strcmp(a, "--command") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "su: option requires an argument -- c\n");
                return 1;
            }
            cmd = argv[++i];
        } else if (strcmp(a, "-s") == 0 || strcmp(a, "--shell") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "su: option requires an argument -- s\n");
                return 1;
            }
            shell = argv[++i];
        } else if (strcmp(a, "-l") == 0 || strcmp(a, "--login") == 0) {
            login = 1;
        } else if (strcmp(a, "-p") == 0 || strcmp(a, "--preserve-environment") == 0 ||
                   strcmp(a, "-m") == 0 || strcmp(a, "-M") == 0 ||
                   strcmp(a, "--mount-master") == 0 || strcmp(a, "-W") == 0 ||
                   strcmp(a, "--no-wrapper") == 0 || strcmp(a, "--ksu-no-new-privs") == 0) {
            /* accepted, ignored */
        } else if (strcmp(a, "-g") == 0 || strcmp(a, "--group") == 0 ||
                   strcmp(a, "-G") == 0 || strcmp(a, "--supp-group") == 0 ||
                   strcmp(a, "-Z") == 0 || strcmp(a, "--context") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "su: option requires an argument: %s\n", a);
                return 1;
            }
            i++; /* skip value */
        } else if (strcmp(a, "-v") == 0 || strcmp(a, "-V") == 0) {
            printf("%s\n", KSUD_VERSION);
            return 0;
        } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            printf("Usage: su [options] [-] [user [argument...]]\n");
            return 0;
        } else {
            /* unknown option: ignore to stay permissive */
        }
    }

    /* optional user name (default root) */
    if (i < argc && argv[i][0] != '-') {
        /* user argument: consume it (only root/0 supported) */
        i++;
    }

    const char *path = getenv("PATH");
    char newpath[1024];
    snprintf(newpath, sizeof(newpath), "/data/adb/ksu/bin:%s", path ? path : "/sbin:/system/bin:/system/xbin");
    setenv("PATH", newpath, 1);
    setenv("USER", "root", 1);
    setenv("LOGNAME", "root", 1);
    setenv("HOME", "/data", 1);
    setenv("SHELL", shell, 1);

    char **nargv;
    if (cmd) {
        nargv = calloc(4, sizeof(char *));
        if (!nargv)
            return 1;
        nargv[0] = (char *)shell;
        nargv[1] = "-c";
        nargv[2] = (char *)cmd;
        nargv[3] = NULL;
    } else {
        int rem = argc - i;
        nargv = calloc(rem + 2, sizeof(char *));
        if (!nargv)
            return 1;
        nargv[0] = (char *)shell;
        if (login) {
            nargv[1] = "-l";
            for (int k = 0; k < rem; k++)
                nargv[2 + k] = argv[i + k];
        } else {
            for (int k = 0; k < rem; k++)
                nargv[1 + k] = argv[i + k];
        }
    }

    execv(shell, nargv);
    fprintf(stderr, "su: exec %s failed: %s\n", shell, strerror(errno));
    return 1;
}

int main(int argc, char **argv)
{
    const char *arg0 = argc > 0 ? argv[0] : "ksud";

    if (is_su_invocation(arg0))
        return su_main(argc, argv);

    if (argc > 1) {
        if (strcmp(argv[1], "post-fs-data") == 0 || strcmp(argv[1], "services") == 0 ||
            strcmp(argv[1], "boot-completed") == 0 || strcmp(argv[1], "sulogd") == 0)
            return 0;
        if (strcmp(argv[1], "version") == 0 || strcmp(argv[1], "--version") == 0) {
            printf("%s\n", KSUD_VERSION);
            return 0;
        }
    }
    fprintf(stderr, "%s: minimal KernelSU userspace shim\n", arg0);
    return 0;
}
