/*
 * KernelSU handoff.
 *
 * The script is timer-native's, with one structural difference that comes from
 * the capability set this chain ends up with:
 *
 *   timer-native success: CapPrm/CapEff/CapBnd = 000001ffffffffff  (FULLCAP)
 *   this chain, measured : CapPrm/CapEff/CapBnd = 0000000e000500c0  (no DAC_OVERRIDE)
 *
 * The 8-byte store emits a fixed pattern (05 00 0e 00 <0|1> ...), so bit 1
 * (DAC_OVERRIDE) can never be set.  Without it, uid 0 is "other" on
 * /data/local/tmp (0771 shell:shell): it can execute there but not create
 * files, so `late-load` cannot extract its own module.  That is why this chain
 * pre-loads the module itself (loadko) from a symbol-bound image the parent
 * staged, and only then asks `late-load` to do the rest.
 *
 * Manager support, measured: SukiSU Nova works.  KernelSU (weishu) 3.3.1 loads
 * the module and `su` works, but its manager app cannot retrieve the driver fd
 * because the `ksud` it spawns is seccomp-filtered and 3.3.1 has no inherited-fd
 * path in that build; that is a manager-side limitation, not something this
 * payload can fix.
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
        "if [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing for selected manager'; exit 1; fi\n"
        "echo \"[ksu] ksud=$KSUD version=$(\"$KSUD\" --version 2>&1 | head -1)\"\n"
        "echo \"[ksu] ksu_info=$(\"$KSUD\" debug info 2>&1 | tr '\\n' ' ')\"\n"
        /*
         * Full-cap path first.  With cap_bset = 0x01ffffffffff the shell
         * has CAP_SYS_ADMIN (setns + kptr_restrict), CAP_DAC_OVERRIDE
         * (/data/local/tmp 0771), CAP_SYS_MODULE (init_module) and
         * CAP_MAC_ADMIN, so the manager's own ksud can locate the KO,
         * bind kallsyms, replace the vendor vermagic and call init_module
         * itself.  That is the timer-native flow.
         *
         * The parent's pre-bound ksu_patched.ko.N remains the fallback:
         * if the chain did not land, the child only has the old fixed-word
         * bset and uses `wacom loadko` before asking late-load to install.
         */
        "CAPBND=$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status)\n"
        "CAPEFF=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status)\n"
        "echo \"[ksu] capbnd=$CAPBND capeff=$CAPEFF\"\n"
        "LATE=0\n"
        "MODS=0\n"
        "grep -q '^kernelsu ' /proc/modules 2>/dev/null && MODS=1\n"
        "if [ \"$CAPBND\" = \"000001ffffffffff\" ] && [ \"$MODS\" = \"0\" ]; then\n"
        "  echo '[ksu] full caps: ksud late-load loads kernelsu.ko'\n"
        "  \"$KSUD\" late-load --allow-shell --package-name \"$PKG\"; RC=$?\n"
        "  echo \"[ksu] late-load rc=$RC\"\n"
        /* Wait for the daemon to finish loading, not for the launcher.  A
         * failed load must not race the fallback loadko against a second
         * in-flight module load. */
        "  i=0\n"
        "  while [ $i -lt 100 ]; do\n"
        "    MODS=0\n"
        "    grep -q '^kernelsu ' /proc/modules 2>/dev/null && MODS=1\n"
        "    [ \"$MODS\" != \"0\" ] && break\n"
        "    sleep 0.2; i=$((i+1))\n"
        "  done\n"
        "  [ \"$MODS\" != \"0\" ] && LATE=1\n"
        "fi\n"
        "MODS=0\n"
        "grep -q '^kernelsu ' /proc/modules 2>/dev/null && MODS=1\n"
        "if [ \"$MODS\" = \"0\" ]; then\n"
        "  echo '[ksu] fallback: manual loadko'\n"
        "  /data/local/tmp/wacom loadko 2>&1; echo \"[ksu] loadko rc=$?\"\n"
        "  LATE=0\n"
        "fi\n"
        "chmod 711 /data/adb 2>/dev/null\n"
        "MODS=0\n"
        "grep -q '^kernelsu ' /proc/modules 2>/dev/null && MODS=1\n"
        "echo \"[ksu] modules_loaded=$MODS\"\n"
        "if [ \"$MODS\" = \"0\" ]; then\n"
        "  echo '[ksu] module not loaded; skipping late-load install'\n"
        "elif [ \"$LATE\" = \"0\" ]; then\n"
        "  \"$KSUD\" late-load --allow-shell "
        "--package-name \"$PKG\"\n"
        "  echo \"[ksu] late-load rc=$?\"\n"
        "  echo \"[ksu] ksu_ver=$(\"$KSUD\" debug version 2>&1 | head -1)\"\n"
        "fi\n"
        /*
         * late-load double-forks and its optional scripts may still be
         * running.  Root only needs the kernel driver, which is already
         * live once modules_loaded=1.  Poll the driver's own version for
         * at most 2s; do not wait for late-load's async scripts or for a
         * daemon PID to disappear.
         */
        "i=0\n"
        "while [ $i -lt 10 ]; do\n"
        "  KV=$(\"$KSUD\" debug version 2>&1 | grep 'Kernel Version:' | head -1)\n"
        "  echo \"[ksu] debug_version=$KV\"\n"
        "  case \"$KV\" in *\"Kernel Version: 0\"*) ;; *) break;; esac\n"
        "  sleep 0.2; i=$((i+1))\n"
        "done\n"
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
