#!/usr/bin/env python3
"""Host-side checks for histogram-native (CVE-2026-99235 on 6.1.x).

No compiler and no device needed.  Verifies:
  1. every target-<release>.h value against the release Image kallsyms,
     call-site disassembly and vmlinux.btf;
  2. the payload/hist layout the UAF uses is the same layout the BTF defines;
  3. the source ordering invariants that make the chain safe:
       - arm (ok_to_free_tracepoints=0) is the first UAF write;
       - every write is a forked child that parks after reading back the target;
       - the trigger file is never read after fire;
       - tracefs is enabled before the slide leak, tracing starts before the
         fork+exec child, and the cred/task are discovered before patching;
       - vr.ko is disarmed before creds, the SELinux window opens before wake,
         and the worker runs ksud late-load only after the full cap_bset;
  4. the three binaries exist, are aarch64 ELF64, and match the published app
     assets when the app tree is present.
"""
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import gen_targets as gt  # noqa: E402

FAIL = []


def check(name, ok, detail=""):
    print(("  ok   " if ok else "  FAIL ") + name + ("  " + detail if detail else ""))
    if not ok:
        FAIL.append(name)


def read(name):
    return (HERE / name).read_text(encoding="utf-8")


def define(header, macro):
    m = re.search(rf"^#define {re.escape(macro)}\s+(\S+)", header, re.M)
    if not m:
        return None
    v = m.group(1).rstrip("UuLl")
    try:
        return int(v, 0)
    except ValueError:
        return m.group(1)


print("== 1. target headers vs Image + BTF")
headers = {}
for rel in gt.BUILDS:
    h = read(f"target-{rel}.h")
    headers[rel] = h
    cfg = gt.BUILDS[rel]
    img = Path(cfg["img"]).read_bytes()
    syms = gt.load_kallsyms(cfg["kallsyms"])
    btf = gt.Btf(cfg["btf"])
    ok = True
    for macro, name in gt.SYMBOLS:
        got = define(h, macro)
        if got != syms.get(name):
            ok = False
            print(f"    {rel} {macro}={got} vs {name}={syms.get(name)}")
    cred_site = gt.return_site(img, syms, "prepare_creds",
                               ("kmem_cache_alloc", "kmem_cache_alloc_noprof"))
    task_site = gt.return_site(img, syms, "dup_task_struct",
                               ("kmem_cache_alloc_node", "kmem_cache_alloc_node_noprof"))
    if define(h, "CRED_SITE_STATIC") != cred_site or define(h, "CRED_SITE_LOW21") != (cred_site & 0x1FFFFF):
        ok = False
    if define(h, "TASK_SITE_LOW21") != (task_site & 0x1FFFFF):
        ok = False
    for macro, st, fld in gt.BTF_FIELDS:
        if define(h, macro) != btf.field(st, fld):
            ok = False
            print(f"    {rel} {macro}={define(h, macro)} vs BTF {st}.{fld}={btf.field(st, fld):#x}")
    sdata, bss = syms["_sdata"], syms["__bss_stop"]
    if define(h, "TARGET_BOUNDS_LO") != sdata or define(h, "TARGET_BOUNDS_HI") != bss:
        ok = False
    check(f"{rel}: 9 symbols + 55 BTF offsets + sites + bounds", ok,
          f"cred_site={cred_site:#x} task_low21={task_site & 0x1fffff:#x}")
    # pre-check known call-site values from the wacom-native 6.1 profiles
    known = {"6.1.57": 0xEAA48, "6.1.124": 0xE8EC0, "6.1.145": 0xE9A30}
    check(f"{rel}: prepare_creds call-site low21 matches known profile",
          (cred_site & 0x1FFFFF) == known[rel], hex(cred_site & 0x1FFFFF))
    check(f"{rel}: cred size 0xB0, hist_trigger_data 0x7E8",
          btf.size("cred") == 0xB0 and btf.size("hist_trigger_data") == 0x7E8)
    check(f"{rel}: field_var_hist 16B (vulnerable layout)",
          btf.size("field_var_hist") == 0x10)

print("\n== 2. payload layout vs BTF")
h145 = headers["6.1.145"]
btf145 = gt.Btf(gt.BUILDS["6.1.145"]["btf"])
# cve.c writes payload offsets as literals; verify the macros it uses are right.
location = {
    "FILE_OFF": 0x100, "CALL_OFF": 0x200, "CLASS_OFF": 0x300,
    "FIELD_OFF": 0x3A0, "TP_OFF": 0x580, "FUNCS_OFF": 0x10, "PROBE_OFF": 0x5F0,
}
for k, v in location.items():
    check(f"payload slot {k}={v:#x} inside 1600 B", v + 0x40 <= 1600)
check("payload length 1600 -> kmalloc-2048 (htd 2024)",
      define(read("histogram.h"), "PAYLOAD_LEN") == 1600 and btf145.size("hist_trigger_data") == 2024)
for macro, expr in {
    "HTD_FILE": 0xE0, "TEF_CALL": 0x10, "TEF_TR": 0x28, "TEF_TRIGGERS": 0x38,
    "TEF_FLAGS": 0x48, "TEF_SM_REF": 0x50, "TEF_TM_REF": 0x54,
    "TEC_CLASS": 0x10, "TEC_TP": 0x18, "TEC_FLAGS": 0x70,
    "TCL_SYSTEM": 0x0, "TCL_PROBE": 0x8, "TCL_REG": 0x18, "TCL_FIELDS": 0x30,
    "TP_NAME": 0x0, "TP_SCKEY": 0x18, "TP_ITER": 0x28, "TP_FUNCS": 0x40,
    "EVD_CMDOPS": 0x18, "EVD_PRIV": 0x30, "EVD_LIST": 0x40, "EVD_NAME": 0x50, "EVD_NAMED": 0x58,
    "FEF_NAME": 0x10, "FEF_TYPE": 0x18, "FEF_FILTER_TYPE": 0x20,
    "FEF_OFFSET": 0x24, "FEF_SIZE": 0x28, "FEF_SIGNED": 0x2c,
}.items():
    check(f"{macro} == {expr:#x}", define(h145, macro) == expr)
cve = read("cve.c")
for needle in ["(efault)"]:
    check(f"trace.c parser handles {needle}", needle in read("trace.c"))
check("cve.c uses trace_event_reg body (no .cfi_jt on 6.1)",
      "SYM_TRACE_EVENT_REG + g_slide" in cve and "cfi_jt" not in cve)
check("cve.c writes static_call_key=T, iterator=V, funcs=class->probe",
      "TP_OFF + TP_SCKEY, T" in cve and "TP_OFF + TP_ITER, V" in cve
      and "TP_OFF + TP_FUNCS, pay + FUNCS_OFF" in cve)

print("\n== 3. source ordering / safety invariants")
cve = read("cve.c")
cred = read("cred.c")
trace = read("trace.c")
main_c = read("main.c")
vr = read("vr.c")
sel = read("selinux.c")
ksu = read("ksu.c")
util = read("util.c")

# write8_common: fork -> do_prep -> do_fire -> verify -> report -> park
hw = cve[cve.find("static int write8_common("):]
check("write8_common forks", "fork()" in hw)
i_prep = hw.find("do_prep(")
i_fire = hw.find("do_fire(")
i_ver = hw.find("verify_target(")
i_park = hw.find("sleep(600)")
check("child order: prep -> fire -> verify target -> park",
      0 <= i_prep < i_fire < i_ver < i_park)
check("child parks only after success status", "status == 0" in hw and "sleep(600)" in hw)
check("parent waits for child status before returning", "poll(&pf" in hw and "res == 0" in hw)
check("hist_write8 and hist_write8_fakecred share write8_common",
      "write8_common(T, V, tag, verify, NULL, NULL)" in cve
      and "write8_common(T, 0, tag, VERIFY_EXACT, cred_img, pay_out)" in cve)
check("fake cred payload records its slot in shared memory",
      "sh->last_pay = p.pay" in hw and "*pay_out = sh->last_pay" in hw)

# do_fire must not read the RSS trigger file after fire
df = cve[cve.find("static int do_fire("):cve.find("static int verify_target(")]
check("do_fire never reads rss_stat trigger file", "rd_file" not in df and "strstr" not in df)
check("do_prep verifies reclaim before returning", "verify_slot(" in cve and "slot not reclaimed" in cve)
prep = cve[cve.find("static int do_prep("):cve.find("static int do_fire(")]
i_vs = prep.find("verify_slot(")
i_del = prep.rfind('wr_file(POW, "!hist:name=h1x:keys=common_pid")', 0, i_vs)
i_pin = prep.find("pin_write_cpu()")
i_h1_create = prep.find('wr_file(POW, "hist:name=h1x:keys=common_pid")')
i_pairs = prep.find("open_pair(&tx, &rx)")
i_start = prep.find("capture_start(")
i_go = prep.find("capture_go(")
i_freeze = prep.find("capture_freeze(")
i_top = prep.find("topup_all_cpus(")
i_stop = prep.find("capture_stop(")
check("do_prep pins the write child to one CPU before H1 is created",
      0 <= i_pin < i_h1_create)
check("pin helper selects one allowed CPU with sched_setaffinity (prefers CPU 6)",
      "sched_getaffinity(0, sizeof(avail), &avail)" in cve
      and "sched_setaffinity(0, sizeof(set), &set)" in cve
      and "CPU_ISSET(6, &avail)" in cve and "CPU_SET(cpu, &set)" in cve)
check("do_prep: build payload -> pre-open pairs -> start helpers -> go -> delete H1",
      0 <= prep.find("build_payload(") < i_pairs < i_start < i_go < i_del)
check("no socket or trigger-file read between del_h1 and verify",
      "open_pair(" not in prep[i_del:i_vs] and "rd_file" not in prep[i_del:i_vs])
check("do_prep freezes helpers and tops up every CPU before verify",
      0 <= i_del < i_freeze < i_top < i_vs)
i_pf = prep.find("pfast_setup(")
i_pfc = prep.rfind("pfast_cleanup()", 0, i_vs)
check("pfast poller is built before del_h1 and removed after topup before verify",
      0 <= i_pf < i_del and i_top < i_pfc < i_vs)
check("pfast poll falls back to the slow reader when unproductive",
      "pfast poll unproductive, slow poll" in prep
      and "pfast unavailable, using slow poll" in prep)
check("named_h1 walks the named trigger list newest-first",
      "kread64(head + 8, &node)" in cve and "EVD_NAMED + 8, &node" in cve)
check("power event_file is cached in shared memory across write children",
      "sh->fp" in cve and "cve_shared_init()" in main_c)
check("verify_slot batches kfast reads when the kprobe reader is active",
      "kfast_active()" in cve and "kread_many64(" in cve)
check("kread_batch uses kfast when ready and keeps the slow fallback",
      "kfast_read_raw(" in trace and 'wr_file(RSS, hist) == 0' in trace
      and "parse_synth_fields(g_trace_buf" in trace)
check("kfast creation failure falls back to the slow reader",
      "kprobe unavailable, staying on slow reader" in trace)
run_c = main_c[main_c.find("static int mode_run("):main_c.find("int main(")]
check("parent enables kfast after cve_prepare before the first write",
      0 <= run_c.find("cve_prepare()") < run_c.find("kfast_try_enable()")
      < run_c.find("hist_arm_oktf("))
i_succ = prep.find("slot verified (capture frozen")
check("do_prep only stops capture helpers on failure; success leaves them frozen",
      0 <= i_vs < i_stop < i_succ and prep.count("capture_stop(") == 1)
check("do_prep retries verify before abort and rolls back a del_h1 no-op",
      "retry the full verify once" in prep and "del_h1 was a no-op" in prep
      and "ABORT" in prep)
check("do_prep never deletes H2 after a missed reclaim",
      "ABORT" in prep and "!%s" in prep)
check("H2 name is unique per write", "g_h2_seq" in cve)

# capture helpers cycle a per-CPU queue between qhi and qlo, close inherited
# fds, and are frozen with SIGUSR1; frozen helpers stay parked on success.
sc = cve[cve.find("static void sprayer_child("):cve.find("static void capture_limits(")]
check("sprayer_child pins its CPU and cycles qhi/qlo with recv+send",
      "pin_cpu(cpu)" in sc and "nice(19)" in sc
      and "len_q < g_cap_qhi" in sc and "len_q > g_cap_qlo" in sc
      and "recv(pair[1]" in sc and "send(pair[0], pl, PAYLOAD_LEN" in sc)
check("sprayer_child handles SIGUSR1/SIGUSR2 freeze and SIGTERM exit",
      "SIGUSR1, spray_on_frz" in sc and "SIGUSR2, spray_on_frz" in sc
      and "SIGTERM, spray_on_term" in sc and "_exit(0)" in sc)
cs = cve[cve.find("static int capture_start("):cve.find("static void capture_go(")]
check("capture_start waits for helper ready and closes inherited fds",
      "c != 'R'" in cs and "poll(&pf, 1, 2000)" in cs
      and "for (int fd = 3; fd < 256; fd++)" in cs and "F_DUPFD" in cs)
check("topup claims the head of every CPU freelist from pre-opened pairs",
      "for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)" in cve
      and "sched_setaffinity(0, sizeof(one), &one)" in cve
      and "CAPTURE_PER_CPU_TOPUP" in prep)

# arm is the first write in mode_run and mode_write
arm = cve[cve.find("int hist_arm_oktf("):]
check("arm writes ok_to_free with VERIFY_LOW_BYTE",
      "SYM_OK_TO_FREE + slide" in arm and "VERIFY_LOW_BYTE" in arm)
run = main_c[main_c.find("static int mode_run("):main_c.find("int main(")]
wr = main_c[main_c.find("static int mode_write("):main_c.find("static int mode_run(")]
i_arm = run.find("hist_arm_oktf(")
i_vr = run.find("vr_disarm(")
i_cred = run.find("install_fake_cred(")
i_sel = run.find("selinux_window_store(")
i_wake = run.find("write(go_w, g_safemode")
check(f"mode_run: arm({i_arm}) -> vr({i_vr}) -> cred({i_cred}) -> selinux({i_sel}) -> wake({i_wake})",
      0 <= i_arm < i_vr < i_cred < i_sel < i_wake)
check("mode_write arms ok_to_free as its only write",
      "hist_arm_oktf(" in wr and "install_fake_cred(" not in wr and "vr_disarm(" not in wr)
check("mode_write/run enable tracefs, calibrate, then disable kmem",
      "trace_enable()" in wr and wr.find("trace_enable()") < wr.find("calibrate()")
      and "trace_disable_kmem()" in wr)
check("mode_run enables tracefs before calibrate",
      0 <= run.find("trace_enable()") < run.find("calibrate()"))
check("mode_run checks leftovers before writing",
      0 <= run.find("cve_leftover_check()") < run.find("discover_cred("))
i_dis = run.find("discover_cred(")
i_arm = run.find("hist_arm_oktf(")
i_kmoff = run.find("trace_disable_kmem()", i_dis)
check("mode_run refuses a second run when ok_to_free is already 0",
      "ok_to_free_tracepoints already 0 this boot" in run and "hard reboot before another run" in run)
check("mode_run disables kmem after discovery and before UAF writes",
      0 <= i_dis < i_kmoff < i_arm)

# discover_cred: tracing starts before fork; reads all 8 CPUs; scans cred + task
dc = cred[cred.find("int discover_cred("):cred.find("/*\n * Patch")]
check("discover_cred starts tracing before spawn_wait_child",
      0 <= dc.find("trace_start()") < dc.find("spawn_wait_child("))
check("discover_cred reads every CPU", "for (int c = 0; c < 8; c++)" in dc)
check("discover_cred scans cred and task", "scan_cred(" in dc and "scan_task(" in dc)
check("discover_cred stops tracing after the exec", dc.find("trace_stop()") > dc.find("spawn_wait_child("))
check("cred scanner matches 6.1 record layout",
      "u32le(b, i - 12)" in cred and "u64le(b, i + 8) != CRED_REQ_SIZE" in cred)
check("task scanner uses per-target site and alloc window",
      "TASK_SITE_LOW21" in cred and "TASK_ALLOC_BYTES" in cred)
fc = cred[cred.find("int install_fake_cred("):]
check("fake cred is installed with two pointer writes (real_cred + cred)",
      "hist_write8_fakecred(task + TS_REAL_CRED" in fc
      and "hist_write8(task + TS_CRED, fake" in fc
      and fc.count("hist_write8") == 2)
check("fake cred has zero ids, five full capability sets and old refs",
      "memset(img, 0, sizeof(img))" in fc and fc.count("CAPFULL") == 5
      and all(k in fc for k in ("CRED_SECURITY", "CRED_USER", "CRED_USER_NS",
                                "CRED_UCOUNTS", "CRED_GROUP")))
check("fake cred refs are validated before the first write",
      "read_cred_refs(cred, &cref)" in run and "is_kernel_ptr(out->security)" in cred
      and "is_kernel_ptr(out->user_ns)" in cred)
check("install_fake_cred takes the pre-read refs",
      "install_fake_cred(task, &cref)" in main_c
      and "const struct cred_refs *r" in cred)
hdr = read("histogram.h")
check("fake cred image sits in the payload gap 0x400..0x4AF",
      re.search(r"#define CRED_OFF\s+0x400UL", hdr) is not None
      and re.search(r"#define CRED_IMAGE_LEN\s+0xB0U", hdr) is not None
      and 0x3A0 + 0x40 <= 0x400 and 0x400 + 0xB0 <= 0x520)

# vr order: tp first, then flags, then tagB
vd = vr[vr.find("int vr_disarm("):]
i_tp = vd.find('"vr.tp"')
i_fl = vd.find('"vr.flags"')
i_tb = vd.find('"vr.tagB"')
check(f"vr order tp({i_tp}) -> flags({i_fl}) -> tagB({i_tb})", 0 <= i_tp < i_fl < i_tb)
check("vr target writable check", "is_writable(tp + TP_FUNCS" in vd)
check("safemode writes disable markers", "disable" in vr and "/data/adb/modules" in vr)

# selinux: exact write inside selinux_state preserving upper 7 bytes
check("selinux reads state, clears only low byte, writes state",
      "kread64(state, &cur)" in sel and "cur & ~0xffULL" in sel and "hist_write8(state, val" in sel)

# trace leak + read
check("trace_enable waits by wall clock", "now_ms() + 500" in trace)
check("trace_enable kicks rss_stat and posix timers",
      "kick_rss_stat();" in trace and "timer_create(CLOCK_MONOTONIC" in trace)
check("leak uses prepare_creds call site low21", "CRED_SITE_LOW21" in trace and "CRED_SITE_STATIC" in trace)
check("leak requires 2 MiB alignment and kernel cred pointer",
      "KASLR_ALIGN - 1" in trace and "is_kernel_ptr(ptr)" in trace)
check("leak scans every CPU", "for (int cpu = 0; cpu < 8 && !found; cpu++)" in trace)
check("synthetic read parser handles both field formats",
      "synth_ensure(" in trace and "(efault)" in trace and "bogus" in trace)
check("synthetic read only accepts records emitted by this task",
      "want_pid" in trace and "pid == want_pid" in trace)
check("build mode prints plain lines the app staging probe matches",
      'printf("histogram build %s\\n"' in main_c)
check("kread fires via rss_stat enable + common_pid filter",
      'wr_file(ENABLE, "1\\n")' in trace and "if common_pid == %d" in trace)

# ksu script
check("ksu script checks CapBnd 000001ffffffffff", '000001ffffffffff' in ksu)
check("ksu runs late-load with allow-shell and package",
      "late-load --allow-shell --package-name" in ksu)
check("ksu waits /proc/modules kernelsu and restores enforcing",
      "/proc/modules" in ksu and "enforce=1" not in ksu  # literal script uses echo 1 line
      and "echo 1 > /sys/fs/selinux/enforce" in ksu)

# completion protocol / signals
check("main reads app completion env vars",
      "HISTOGRAM_COMPLETION_PATH" in main_c and "WACOM99491_COMPLETION_PATH" in main_c
      and "TIMERZ9_COMPLETION_PATH" in main_c)
check("finish_run writes one byte without creating the file",
      "O_WRONLY | O_TRUNC | O_CLOEXEC" in util and "done = 1" in util)
check("main ignores SIGPIPE/SIGINT/SIGTERM",
      "signal(SIGPIPE, SIG_IGN)" in main_c and "signal(SIGINT, SIG_IGN)" in main_c
      and "signal(SIGTERM, SIG_IGN)" in main_c)
check("wait mode reports uid/euid over pipe and runs ksu",
      "CHILD_HELLO" in main_c and "CHILD_MAGIC" in main_c and "ksu_late_load()" in main_c)

print("\n== 4. binaries + app assets")
build = read("build.cmd")
check("build.cmd builds histogram, histogram-6.1.124, histogram-6.1.57",
      "call :build 6.1.145 histogram" in build and "call :build 6.1.124 histogram-6.1.124" in build
      and "call :build 6.1.57 histogram-6.1.57" in build)
assets = ROOT / "TimerZ9Turbo-src" / "app" / "src" / "main" / "assets"
for name in ["histogram", "histogram-6.1.124", "histogram-6.1.57"]:
    p = HERE / name
    ok = p.exists() and p.stat().st_size > 100000
    if ok:
        hdr = p.read_bytes()[:20]
        ok = hdr[:4] == b"\x7fELF" and hdr[4] == 2 and hdr[18] == 0xB7
    check(f"{name} is an aarch64 ELF64 binary", ok, f"{p.stat().st_size if p.exists() else 0} bytes")
    ap = assets / name
    if ap.exists():
        check(f"asset {name} matches local binary", ap.read_bytes() == p.read_bytes())
    else:
        check(f"asset {name} present", False)

print("\nHISTOGRAM_VERIFY=" + ("PASS" if not FAIL else f"FAIL ({len(FAIL)})"))
sys.exit(0 if not FAIL else 1)
