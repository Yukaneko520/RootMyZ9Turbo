/*
 * KernelSU handoff: full-capability path only.
 *
 * The EV_PWR chain gives the uid-0 child cap_bset = 0x01ffffffffff, so the
 * manager's own `ksud late-load` can do everything itself:
 *
 *   - lower kptr_restrict (CAP_SYS_ADMIN)
 *   - read /proc/kallsyms and bind imports
 *   - replace the vendor vermagic from /dev/kmsg
 *   - init_module (CAP_SYS_MODULE)
 *   - install /data/adb, apply policy, restart the manager
 *
 * There is no offline KO binder and no `loadko` fallback.  If the full
 * bounding set is absent, the script aborts instead of pretending to load.
 */
#include "wacom.h"

/* Returns 0 only when the whole script is on disk, so a partial write cannot
 * be sourced later. */
int ksu_write_script(void)
{
    static const char script[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] start uid=$(id -u) selinux=$(getenforce)\"\n"
        "grep -E '^(Cap|Seccomp)' /proc/self/status\n"
        "PKG=$(head -n 1 /data/local/tmp/su_manager_pkg 2>/dev/null)\n"
        "if [ -z \"$PKG\" ]; then echo '[ksu] manager package missing'; exit 1; fi\n"
        "echo \"[ksu] manager pkg=$PKG\"\n"
        "KSUD=$(head -n 1 /data/local/tmp/ksud_path 2>/dev/null)\n"
        "if [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing'; exit 1; fi\n"
        "echo \"[ksu] ksud=$KSUD version=$(\"$KSUD\" --version 2>&1 | head -1)\"\n"
        "CAPBND=$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status)\n"
        "CAPEFF=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)\n"
        "echo \"[ksu] capbnd=$CAPBND capeff=$CAPEFF\"\n"
        "if [ \"$CAPBND\" != \"000001ffffffffff\" ]; then\n"
        "  echo '[ksu] full cap_bset missing; aborting'\n"
        "  echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "  exit 1\n"
        "fi\n"
        /*
         * late-load double-forks and may keep a daemon whose cmdline is still
         * `late-load` after the module is Live.  Wait on the kernel state, not
         * on that PID: /proc/modules is the load completion signal we need.
         */
        "\"$KSUD\" late-load --allow-shell --package-name \"$PKG\"; RC=$?\n"
        "echo \"[ksu] late-load rc=$RC\"\n"
        "i=0\n"
        "while [ $i -lt 100 ]; do\n"
        "  MODS=0\n"
        "  grep -q '^kernelsu ' /proc/modules 2>/dev/null && MODS=1\n"
        "  [ \"$MODS\" != \"0\" ] && break\n"
        "  sleep 0.2; i=$((i+1))\n"
        "done\n"
        "if [ \"$MODS\" = \"0\" ]; then\n"
        "  echo '[ksu] module not live after late-load; aborting'\n"
        "  echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "  exit 1\n"
        "fi\n"
        "echo '[ksu] module live'\n"
        /* The driver query proves kernel-side root.  It does not prove the
         * optional late-load scripts finished; those are deliberately not
         * part of the completion gate. */
        "i=0\n"
        "while [ $i -lt 10 ]; do\n"
        "  KV=$(\"$KSUD\" debug version 2>&1 | grep 'Kernel Version:' | head -1)\n"
        "  echo \"[ksu] debug_version=$KV\"\n"
        "  case \"$KV\" in *\"Kernel Version: 0\"*) ;; *) break;; esac\n"
        "  sleep 0.2; i=$((i+1))\n"
        "done\n"
        "chmod 711 /data/adb 2>/dev/null\n"
        "MODS=0\n"
        "grep -q '^kernelsu ' /proc/modules 2>/dev/null && MODS=1\n"
        "echo \"[ksu] modules_final=$MODS\"\n"
        "echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "echo \"[ksu] enforce=$(getenforce)\"\n";
    static const char path[] = "/data/local/tmp/ksu_stage.sh";
    ssize_t n;
    int fd, rc = 0;

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0)
        return -1;
    n = write(fd, script, sizeof(script) - 1);
    if (n != (ssize_t)(sizeof(script) - 1))
        rc = -1;
    if (close(fd))
        rc = -1;
    if (chmod(path, 0755))
        rc = -1;
    return rc;
}

/*
 * Run the script from the uid-0 child.  timer-native lets it inherit the
 * child's stdout, which is the app's log file, so the script's own lines land
 * in the log without any redirection here.
 */
int ksu_late_load(void)
{
    char *const envp[] = {
        (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
        (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
        (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
        NULL,
    };
    pid_t kw;
    int kst = 0;

    kw = fork();
    if (kw == 0) {
        char *const kav[] = { (char *)"sh",
                             (char *)"/data/local/tmp/ksu_stage.sh", NULL };

        execve("/system/bin/sh", kav, envp);
        _exit(127);
    }
    if (kw > 0) {
        (void)waitpid(kw, &kst, 0);
        wlog("[+] ksu: worker exit=%#x\n", kst);
    }
    return kw > 0 ? 0 : -1;
}

void ksu_cleanup(void)
{
    (void)unlink("/data/local/tmp/ksu_stage.sh");
}
