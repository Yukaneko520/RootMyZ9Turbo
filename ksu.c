/*
 * KernelSU handoff.
 *
 * The script itself is timer-native's, verbatim -- including the late-load
 * invocation, the daemonised-process wait and the Enforcing restore. That
 * script is proven on this ROM (log 20261202-003524: Nova 3.0.0, uid 0,
 * late-load rc=0, "Kernel SU confirmed").
 *
 * The one thing that differs is the capability set feeding that script:
 *
 *   timer-native success: CapPrm/CapEff/CapBnd = 000001ffffffffff
 *   this chain, measured : CapPrm/CapEff/CapBnd = 0000000e000500c0
 *
 * With DAC_OVERRIDE missing, uid 0 is "other" on /data/local/tmp (0771
 * shell:shell) and can only execute there, not create files. `ksud late-load`
 * extracts its module into that directory, the create fails, and it returns 0
 * anyway -- which is precisely the silent failure the log showed
 * ("no embedded module", modules_after=0, late-load rc=0).
 *
 * The prologue below is timer-native's script unchanged apart from read-only
 * diagnostics (ksu_info, a module-extract probe, modules_after, ksu_ver), so a
 * failure names its own cause instead of reporting "late-load rc=0" and
 * nothing else.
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
        "ls -l \"$KSUD\" 2>&1 | head -1\n"
        "echo \"[ksu] ksud=$KSUD version=$(\"$KSUD\" --version 2>&1 | head -1)\"\n"
        "echo \"[ksu] ksu_info=$(\"$KSUD\" debug info 2>&1 | tr '\\n' ' ')\"\n"
        "rm -f /data/local/tmp/probe.ko\n"
        "\"$KSUD\" debug extract-binary android14-6.1_kernelsu.ko /data/local/tmp/probe.ko >/dev/null 2>&1\n"
        "if [ -s /data/local/tmp/probe.ko ]; then\n"
        "  echo \"[ksu] module_staged=$(wc -c < /data/local/tmp/probe.ko) bytes\"\n"
        "else\n"
        "  echo '[ksu] module extract FAILED in /data/local/tmp'\n"
        "fi\n"
        /*
         * Load the module FIRST, then let late-load do the userspace half.
         *
         * New CVE/README.md step 6: "The chain then runs the selected manager's
         * ksud late-load: with the module already Live it skips KO loading and
         * only performs install, features, policy and the manager restart."
         *
         * The order used to be reversed here, and the result was exactly what
         * the app showed: /proc/modules had kernelsu and `su` worked, but the
         * manager UI still said "not rooted" -- because late-load had run while
         * no kernel driver existed, so it installed nothing.
         *
         * finit_module must happen inside the permissive window the parent
         * opened, and before the `echo 1 > enforce` at the end.
         */
        "if ! grep -q '^kernelsu ' /proc/modules; then\n"
        "  echo \"[ksu] pre-load enforce=$(cat /sys/fs/selinux/enforce 2>&1)\"\n"
        "  /data/local/tmp/wacom loadko 2>&1; echo \"[ksu] loadko rc=$?\"\n"
        "fi\n"
        "echo \"[ksu] modules_loaded=$(grep -c '^kernelsu ' /proc/modules 2>/dev/null || echo 0)\"\n"
        "if [ \"$(grep -c '^kernelsu ' /proc/modules 2>/dev/null || echo 0)\" = \"0\" ]; then\n"
        "  echo '[ksu] module not loaded; skipping late-load install'\n"
        "else\n"
        "  \"$KSUD\" late-load --allow-shell "
        "--package-name \"$PKG\"\n"
        "  echo \"[ksu] late-load rc=$?\"\n"
        "  echo \"[ksu] ksu_ver=$(\"$KSUD\" debug version 2>&1 | head -1)\"\n"
        "fi\n"
        /* late-load daemonizes. Its launcher exiting does not mean init is done. */
        "ksud_running() {\n"
        "  for exe in /proc/[0-9]*/exe; do\n"
        "    [ \"$exe\" -ef \"$KSUD\" ] || continue\n"
        /* sulogd shares this executable but must not hold up late-load completion. */
        "    cmd=$(tr '\\000' '\\n' 2>/dev/null < \"${exe%/exe}/cmdline\" | sed -n '2p')\n"
        "    [ \"$cmd\" = late-load ] && return 0\n"
        "  done\n"
        "  return 1\n"
        "}\n"
        "echo '[ksu] waiting for late-load to finish'\n"
        "while ksud_running; do sleep 0.2; done\n"
        "echo '[ksu] late-load finished'\n"
        "echo \"[ksu] modules_final=$(grep -c '^kernelsu ' /proc/modules 2>/dev/null || echo 0)\"\n"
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
