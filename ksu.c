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
         * The parent already extracted the module and staged a symbol-bound,
         * vermagic-corrected copy as ksu_patched.ko.N, so the child only calls
         * finit_module.  That has to happen inside the permissive window the
         * parent opened, i.e. before the `echo 1 > enforce` at the end.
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
