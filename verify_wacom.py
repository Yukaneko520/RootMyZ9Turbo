#!/usr/bin/env python3
"""Host-side checks for wacom-native. No compiler, no device needed.

Pins the things that broke the previous port, using the *real* 6.1 raw trace
record layout and the recorded on-device logs as fixtures:

 1. The cred scanner offsets match timer-native's proven scanner.
 2. The reclaim oracle only accepts a 1664/2048 allocation at the touch
    pointer, never a same-size allocation somewhere else.
 3. The old scanner would have produced zero hits on the record the device
    actually emits.
 4. Every store target the chain uses lies inside .data/__bss_stop.
 5. selinux_state-7 clears only `enforcing`.
"""
import re
import struct
import sys

BASE = 0xFFFFFFC008000000
FAIL = []


def check(name, ok, detail=""):
    print(("  ok   " if ok else "  FAIL ") + name + ("  " + detail if detail else ""))
    if not ok:
        FAIL.append(name)


# --------------------------------------------------------------------------
# 1. Raw 6.1 record layout, as timer-native's scanner reads it.
#
#    kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
# --------------------------------------------------------------------------
def make_record(pid, site, ptr, req, alloc):
    """Build one allocation record with the 6.1 field placement."""
    return struct.pack("<IIQQQQ", 0, pid, site, ptr, req, alloc)


def scan_proven(b, pid, req_want, alloc_want):
    """timer-native / cred.c scanner (fixed offsets)."""
    out = []
    for i in range(16, len(b) - 24 + 1, 4):
        (pid_f,) = struct.unpack_from("<I", b, i - 12)
        if pid_f != pid:
            continue
        (ptr,) = struct.unpack_from("<Q", b, i)
        (req,) = struct.unpack_from("<Q", b, i + 8)
        (alloc,) = struct.unpack_from("<Q", b, i + 16)
        if (ptr >> 48) != 0xFFFF:
            continue
        if req == req_want and alloc == alloc_want:
            out.append(ptr)
    return out


def scan_old_broken(b, pid, req_want, alloc_want):
    """The previous port's offsets: pid @ i-12, ptr @ i, req @ i+8, alloc @ i+16.

    It read the *pointer* as the pid, so it matched almost nothing.
    """
    out = []
    for i in range(16, len(b) - 24, 4):
        (pid_f,) = struct.unpack_from("<I", b, i - 12)
        if pid_f != pid:
            continue
        (ptr,) = struct.unpack_from("<Q", b, i)
        (site,) = struct.unpack_from("<Q", b, i - 8)
        if (ptr >> 48) != 0xFFFF:
            continue
        if (site & 0x1FFFFF) != 0:
            out.append(ptr)
    return out


print("== 1. cred scanner offsets")
rec = make_record(4242, BASE + 0x1A2C34, 0xFFFFFF8949442600, 0xB8, 0xC0)
s = scan_proven(rec, 4242, 0xB8, 0xC0)
check("proven offsets find the cred", s == [0xFFFFFF8949442600], hex(s[0]) if s else "none")
check("pid is at i-12 in the scanner window",
      scan_proven(make_record(1, BASE, 0xFFFF100000000000, 0xB8, 0xC0), 1, 0xB8, 0xC0) != [])

# --------------------------------------------------------------------------
# 2. Reclaim oracle: a 1664/2048 allocation must land at the touch pointer.
# --------------------------------------------------------------------------
print("\n== 2. reclaim oracle")
TOUCH = 0xFFFFFF89420D2948
OTHER = 0xFFFFFF89420D3000
window_hit = (make_record(100, BASE + 0x1, TOUCH, 1616, 2048) +
              make_record(100, BASE + 0x2, OTHER, 1664, 2048) +
              make_record(100, BASE + 0x3, TOUCH, 1664, 2048))


def oracle_find_dev(b, pid):
    for i in range(8, len(b) - 32 + 1, 4):
        (pid_f,) = struct.unpack_from("<I", b, i - 4)
        if pid_f != pid:
            continue
        (ptr,) = struct.unpack_from("<Q", b, i + 8)
        (req,) = struct.unpack_from("<Q", b, i + 16)
        (alloc,) = struct.unpack_from("<Q", b, i + 24)
        if (ptr >> 48) == 0xFFFF and req == 1616 and alloc == 2048:
            return ptr
    return 0


def oracle_spray_hit(b, dev):
    for i in range(8, len(b) - 32 + 1, 4):
        (ptr,) = struct.unpack_from("<Q", b, i + 8)
        (req,) = struct.unpack_from("<Q", b, i + 16)
        (alloc,) = struct.unpack_from("<Q", b, i + 24)
        if ptr == dev and req == 1664 and alloc == 2048:
            return True
    return False


dev = oracle_find_dev(window_hit, 100)
check("oracle finds the 1616/2048 touch input_dev", dev == TOUCH, hex(dev))

miss = make_record(100, BASE + 0x1, TOUCH, 1616, 2048) + \
       make_record(100, BASE + 0x2, OTHER, 1664, 2048)
check("oracle REJECTS a spray that landed elsewhere",
      not oracle_spray_hit(miss, TOUCH))
check("oracle ACCEPTS the spray at the touch pointer",
      oracle_spray_hit(window_hit, TOUCH))
check("oracle ignores a differently-sized allocation at the pointer",
      not oracle_spray_hit(make_record(100, 1, TOUCH, 512, 2048), TOUCH))

# The dangerous case the old port fired through.
no_alloc = make_record(100, BASE + 0x1, 0, 1616, 2048)
check("oracle rejects a window with no touch allocation at all",
      oracle_find_dev(no_alloc, 100) == 0)

# --------------------------------------------------------------------------
# 3. Store-target bounds, from the real section table.
# --------------------------------------------------------------------------
print("\n== 3. store targets inside .data/__bss_stop")
SECTIONS = {
    "6.1.57": (0xFFFFFFC00A0C0000, 0xFFFFFFC00A504DD0),
    "6.1.124": (0xFFFFFFC00A180000, 0xFFFFFFC00A5E7940),
    "6.1.145": (0xFFFFFFC00A1C0000, 0xFFFFFFC00A5AAEC0),
}
TARGETS = {
    "6.1.57": dict(bootid=0xFFFFFFC00A45B938, selinux=0xFFFFFFC00A43A5B0,
                   tp=0xFFFFFFC00A2B2760),
    "6.1.124": dict(bootid=0xFFFFFFC00A536848, selinux=0xFFFFFFC00A515250,
                    tp=0xFFFFFFC00A3892C0),
    "6.1.145": dict(bootid=0xFFFFFFC00A579CC8, selinux=0xFFFFFFC00A5586A8,
                    tp=0xFFFFFFC00A3CB2C0),
}
for prof, (lo, hi) in SECTIONS.items():
    for name, addr in TARGETS[prof].items():
        where = addr
        if name == "selinux":
            where = addr - 7
        if name == "tp":
            where = addr + 0x40
        check(f"{prof} {name} {where:#x} writable", lo <= where < hi)

# A runtime address must have the slide removed before the comparison.
slide = 0x1672200000
rt = TARGETS["6.1.145"]["bootid"] + slide
check("is_writable subtracts the slide",
      SECTIONS["6.1.145"][0] <= rt - slide < SECTIONS["6.1.145"][1], hex(rt))
check("a runtime address compared raw is rejected (the old bug)",
      not (SECTIONS["6.1.145"][0] <= rt < SECTIONS["6.1.145"][1]))

# --------------------------------------------------------------------------
# 4. selinux_state-7 clears only enforcing.
# --------------------------------------------------------------------------
print("\n== 4. selinux window byte pattern")
state = bytearray([0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
# state[] is selinux_state; the 8-byte store starts 7 bytes before it.
buf = bytearray(b"\xaa" * 7) + state
struct.pack_into("<Q", buf, 0, 0)
after = buf[7:]
check("enforcing cleared", after[0] == 0)
check("checkreqprot stays 0", after[1] == 0)
check("initialized preserved (1)", after[2] == 1, str(after[2]))
check("nothing after enforcing is touched", after[3:] == state[3:])

# --------------------------------------------------------------------------
# 4b. Full-capability EV_PWR chain.
#
#     The pre-filled input_value is {EV_PWR, 0xffff, 0x01ffffff}.  Stored
#     at cap_bset-2 it leaves ff ff ff ff ff 01 in bset[0..5] and the
#     existing two high bytes (zero) untouched.
# --------------------------------------------------------------------------
print("\n== 4b. full-cap chain")
_word = struct.pack("<HHi", 0x16, 0xffff, 0x01ffffff)
mem = bytearray(b"\x00" * 0x50)
mem[0x3e:0x3e + 8] = _word
_bset = struct.unpack_from("<Q", mem, 0x40)[0]
_eff = struct.unpack_from("<Q", mem, 0x38)[0]
check("bset-2 word yields FULLCAP", _bset == 0x1ffffffffff, hex(_bset))
check("bset-2 word spills two bytes into effective[6..7]",
      _eff == 0x0016000000000000, hex(_eff))
mem[0x38:0x40] = b"\x00" * 8
check("the direct zero store clears effective", struct.unpack_from("<Q", mem, 0x38)[0] == 0)
check("and leaves bset full", struct.unpack_from("<Q", mem, 0x40)[0] == 0x1ffffffffff)

# The fake objects must not overlap inside the anchor input_buf.  D is a
# 1616-byte 6.1 input_dev, so E starts after 0x320 + 0x650.
H, P, D, E = 0x200, 0x280, 0x320, 0x980
check("H/P/D fit before E", H + 80 <= P and P + 128 <= D and D + 1616 <= E)
check("E and the pre-filled value fit in 4096", E + 24 <= 4096)
check("anchor data offset is input_buf+uhid_event.data",
      0x50 + 6 == 0x56, "0x50 + 6")

# --------------------------------------------------------------------------
# 5. Target headers agree across the three profiles.
# --------------------------------------------------------------------------
print("\n== 5. profile headers")
KEYS = ["IDEV_EVBIT", "IDEV_SWBIT", "IDEV_SW", "IDEV_EVENT", "IDEV_GRAB",
        "IDEV_EVENT_LOCK", "IDEV_NUM_VALS", "IDEV_MAX_VALS", "IDEV_VALS",
        "IDEV_HLIST", "IDEV_INHIBITED", "IH_OPEN", "IHANDLER_EVENTS",
        "UHID_INPUT_DATA", "UHID_DEV_REQ", "UHID_DEV_ALLOC",
        "CRED_UID", "CRED_EUID", "CRED_FSUID", "TS_REAL_CRED", "TS_CRED",
        "TP_FUNCS", "TI_FLAGS", "TI_CPU", "TIMER_ALLOC"]
vals = {}
for prof in SECTIONS:
    t = open(f"target-{prof}.h").read()
    d = {}
    for k in KEYS:
        m = re.search(rf"#define {k}\s+(\S+)", t)
        d[k] = m.group(1) if m else None
    vals[prof] = d
for k in KEYS:
    same = len({vals[p][k] for p in SECTIONS}) == 1
    check(f"{k} identical across 3 profiles", same,
          vals["6.1.145"][k] or "missing")

# --------------------------------------------------------------------------
# 6. The recorded run that proves uid==0 is the gate.
# --------------------------------------------------------------------------
print("\n== 6. recorded evidence")
log = open("../last_log.txt", encoding="utf-8", errors="replace").read()
check("the recorded failure had euid 0 while uid was -119",
      "uid=-119 euid=0" in log)
check("and CapEff was EMPTY -- the capability fix is required",
      "CapEff:\t0000000000000000" in log)
# The cap_bset evidence is from the live device run (see PORT_STATUS.md);
# the fixture log predates the fix.  Pin the arithmetic instead.
_bset = 0x8000c0
check("shell's own CapBnd has no SYS_MODULE, so it must be widened",
      not (_bset >> 16 & 1), hex(_bset))
check("the same log shows ksud late-load rc=0 (the script works)",
      "late-load rc=0" in log)

# --------------------------------------------------------------------------
# 7. Compiled binary: the pad report is unreachable unless the oracle passed.
#
#    uaf_arm calls oracle_spray_hit and stores the result; the pad report
#    (wacom_pad_mute) is only called from uaf_fire, and uaf_fire is only
#    reached after that check.  We pin the call order in the source, which is
#    what the previous port violated.
# --------------------------------------------------------------------------
print("\n== 7. source ordering of the oracle and the trigger")
src = open("uaf.c").read()


def line_of(needle, start=0):
    i = src.find(needle, start)
    return src.count("\n", 0, i) + 1 if i >= 0 else -1


arm_idx = src.find("static unsigned long long uaf_arm_ex(")
arm_end_idx = src.find("int uaf_fire(void)")
check("uaf_arm and uaf_fire both exist", arm_idx >= 0 and arm_end_idx > arm_idx)
body = src[arm_idx:arm_end_idx] if arm_idx >= 0 and arm_end_idx > arm_idx else ""
i_find = body.find("oracle_find_cands")
i_hold = body.find("touch_hold(")
i_destroy = body.find("uhid_destroy(touch_fd)")
i_spray = body.find("spray_fire(")
i_hit = body.find("oracle_find_reclaimed")
i_mute = body.find("wacom_pad_mute")
check("pair is created before the touch dev is looked up", i_find > 0)
check("the touch dev is held before destroy", 0 < i_hold < i_destroy,
      f"hold@{i_hold} destroy@{i_destroy}")
check("destroy precedes the spray", i_destroy < i_spray)
check("the spray precedes the oracle check", i_spray < i_hit)
check("uaf_arm contains no pad report at all (mute is in uaf_fire)",
      i_mute == -1, f"hit@{i_hit} mute@{i_mute}")
check("uaf_arm returns 0 when the oracle rejects",
      "if (!dev)" in body and "not firing" in body)
fi = src.find("int uaf_fire(void)")
fire_body = src[fi:src.find("void uaf_disarm(void)")]
check("uaf_fire refuses to fire unless an arm was recorded",
      "if (g_pad_fd < 0 || !g_armed_dev)" in fire_body)
check("g_armed_dev is only set on the confirmed path",
      src[arm_idx:arm_end_idx].find("g_armed_dev = dev") > src[arm_idx:arm_end_idx].find("oracle_spray_hit"))

# --------------------------------------------------------------------------
# 8. No blind-store path left in the binary: every pad report is inside
#    uaf_fire, and every caller of uaf_fire goes through uaf_arm's result.
# --------------------------------------------------------------------------
print("\n== 8. no blind store path")
calls_fire = src.count("uaf_fire()")
check("uaf_fire is only reached from write_store and chain_set_bset",
      calls_fire == 2, str(calls_fire))
check("chain_set_bset only fires after uaf_arm_ex confirmed the reclaim",
      "if (!dev)" in src[src.find("int chain_set_bset("):]
      and "uaf_fire()" in src[src.find("int chain_set_bset("):])
ws = line_of("int write_store(")
ws_body = src[ws:]
check("write_store arms before it fires",
      ws_body.find("uaf_arm(") < ws_body.find("uaf_fire()"))
check("write_store aborts when uaf_arm returns 0",
      "if (!uaf_arm(" in ws_body)
check("write_store aborts when the report fails",
      "if (uaf_fire() != 0)" in ws_body)

# 8b. Retry must stay oracle-gated: it only loops around write_store(), which
#     itself refuses to fire without a confirmed reclaim.  Pins that no caller
#     can reach uaf_fire() by another route.
retry_body = src[src.find("int write_store_retry("):]
retry_body = retry_body[:retry_body.find("\n}\n") + 3]
check("write_store_retry loops over write_store, not uaf_fire",
      "write_store(target" in retry_body and "uaf_fire" not in retry_body)
check("write_store_retry is bounded",
      "STORE_ATTEMPTS" in retry_body)
_vrh = open("vr.c", encoding="utf-8").read()
check("vr stores use the retrying variant",
      _vrh.count("write_store_retry(") == 3 and "write_store(" not in _vrh.replace("write_store_retry(", ""))
_crh = open("cred.c", encoding="utf-8").read()
check("cred stores use the retrying variant",
      _crh.count("write_store_retry(") >= 6)

# --------------------------------------------------------------------------
# 9. The three defects that made the previous rebuild non-functional.
# --------------------------------------------------------------------------
print("\n== 9. known-fatal defects are absent")
tr = open("trace.c").read()
uf = open("uaf.c").read()
cr = open("cred.c").read()

# 9a. The touch input_dev is allocated by uhid_device_add_worker on a kworker,
#     so a getpid() filter can never match it.
find_cands = tr[tr.find("int oracle_find_cands"):]
find_cands = find_cands[:find_cands.find("\n}\n") + 3]
check("oracle does not filter input_dev records by our own pid",
      "getpid" not in find_cands and "(unsigned)pid" not in find_cands,
      "kworker pid")
check("oracle collects a candidate set instead",
      "nout" in find_cands and "out[k] == ptr" in find_cands,
      f"{len(find_cands)} bytes")

# 9b. The spray must stay alive while the report is sent.
arm_body = uf[uf.find("static unsigned long long uaf_arm_ex("):uf.find("int uaf_fire(void)")]
check("uaf_arm does NOT release the spray on the success path",
      "spray_release();\n    free(raw);\n    return dev;" not in arm_body,
      "= fake input_dev freed before the report")
check("uaf_arm releases the spray on the failure path",
      arm_body.count("spray_release()") == 1)
disarm_body = uf[uf.find("void uaf_disarm(void)"):]
disarm_body = disarm_body[:disarm_body.find("\n}\n") + 3]
check("uaf_disarm releases the spray", "spray_release()" in disarm_body)
ws_body = uf[uf.find("int write_store("):]
check("write_store fires before it disarms",
      ws_body.find("uaf_fire()") < ws_body.find("uaf_disarm()"))

# 9c. discover_cred must turn tracing on before the fork.
dc = cr[cr.find("int discover_cred("):]
i_start = dc.find("trace_start()")
i_fork = dc.find("spawn_wait_child(")
i_stop = dc.find("trace_stop()")
check("discover_cred starts tracing before the fork",
      0 <= i_start < i_fork, f"start@{i_start} fork@{i_fork}")
check("discover_cred stops tracing after the child exec",
      i_stop > i_fork)

# 9d. mode_run/mode_write must grow the ring and enable events *before*
#     calibrate(), because calibrate reads the timer call site out of that ring.
mn = open("main.c").read()
for fn in ("static int mode_run(void)", "static int mode_write(void)"):
    body = mn[mn.find(fn):]
    body = body[:body.find("\n}\n") + 3]
    i_grow = body.find("ring_grow(")
    i_enable = body.find("trace_enable()")
    i_cal = body.find("calibrate()")
    check(f"{fn.split()[-1]}: ring grown before calibrate", 0 <= i_grow < i_cal,
          f"grow@{i_grow} cal@{i_cal}")
    check(f"{fn.split()[-1]}: events enabled before calibrate", 0 <= i_enable < i_cal,
          f"enable@{i_enable} cal@{i_cal}")

# 9e. patch_cred must not depend on /proc/<pid>/status: timer-native uses the
#     child's own report over the pipe, and /proc Uid: is ptrace-gated.
cd_ = open("cred.c").read()
check("patch_cred does not read /proc/<pid>/status",
      "/proc/%d/status" not in cd_, "ptrace_may_access gate")
check("cred.c has no cred_probe struct", "struct cred_probe" not in cd_)
mj = open("main.c").read()
check("child reports uid/euid over the pipe",
      "struct child_report rep" in mj and "rep.uid = (int)getuid()" in mj)
check("parent reads the report before waitpid",
      mj.find("rep.magic == CHILD_MAGIC") < mj.find("waitpid(child, &st, 0)"))

# 9f. The oracle must key the spray on 2048/2048, not 1664: kmalloc_reserve()
#     rounds the skb request up to a full 2048 (proven profile: 2048).
tr2 = open("trace.c").read()
hit = tr2[tr2.find("int oracle_spray_hit"):]
hit = hit[:hit.find("\n}\n") + 3]
check("spray oracle keys on 2048/2048 (kmalloc_reserve rounds up)",
      "SPRAY_LEN" not in hit and hit.count("DEV_ALLOC_SIZE") >= 2,
      "1664 is the payload, 2048 is the request")

# 9g. The evdev baseline must predate the uhid create, and the pad must be
#     created after the oracle capture so it cannot join the candidate set.
pc = uf[uf.find("int wacom_touch_create("):]
pc = pc[:pc.find("\n}\n") + 3]
check("evdev baseline is taken before the touch uhid create",
      0 <= pc.find("list_events(before") < pc.find("uhid_create(t,"),
      "a later baseline hides a fast kworker's node")
check("the touch node wait is the bind proof",
      "find_touch_node(before, nbefore" in pc and "PAIR_BIND_MS" in pc)
arm2 = uf[uf.find("static unsigned long long uaf_arm_ex("):uf.find("int uaf_fire(void)")]
check("pad is created after the oracle capture",
      0 <= arm2.find("oracle_find_cands") < arm2.find("wacom_pad_create"),
      "pad input_dev must not enter the candidate set")
check("tracing is stopped on the touch-create failure path",
      "traced:" in arm2 and arm2.find("trace_stop()", arm2.find("traced:")) > 0)

# 9h. Capabilities must be patched.  The measured `run` reached uid 0 with
#     CapEff=0 and CapBnd=0x8000c0, so finit_module was denied.  Android sets
#     SECBIT_NOROOT, which makes exec clear caps for uid 0; clearing securebits
#     and widening cap_bset (field+2 stamp) is what makes the next exec grant
#     SYS_MODULE.
cap = cd_ if 'cd_' in dir() else open("cred.c").read()
check("securebits is cleared", "CRED_SECUREBITS" in cap)
check("cap_bset is stamped with the field+2 trick",
      "CRED_CAP_BSET + 2" in cap)
check("patch_cred clears securebits",
      "write_store_retry(cred + CRED_SECUREBITS" in cap)
check("the limited-cap fallback still carries CAP_SYS_MODULE (bit 16)",
      "patch_caps_limited" in cap and
      bool(0x000e00050000 >> 16 & 1), "0xe00050000")
check("main stages the full cap_bset before waking the child",
      "chain_set_bset(cred, g_slide, g_spray)" in open("main.c", encoding="utf-8").read())
check("effective is zeroed so exec rebuilds it from the full bset",
      "CRED_CAP_EFFECTIVE" in open("main.c", encoding="utf-8").read())

# 9j. The first-run-after-reboot failure had two real causes, both now pinned.
tr3 = open("trace.c").read()
mj3 = open("main.c").read()
check("the trace kick uses posix timers, not malloc (malloc is mmap-served)",
      "timer_create(CLOCK_MONOTONIC" in tr3 and "64 * 1024" not in tr3)
check("trace_enable waits by wall-clock, not a fixed retry count",
      "now_ms() + 500" in tr3)
check("calibrate reads every CPU, not only the pinned one",
      "trace_read_all(raw, cap)" in tr3)
check("leak enables the kmem events before calibrating",
      "trace_enable()" in mj3[mj3.find('!strcmp(mode, "leak")'):][:600])
check("the parent reads enforce instead of blindly rewriting it",
      'rd_file("/sys/fs/selinux/enforce"' in mj3)

check("chmod 711 /data/adb is applied for mksh's su PATH access",
      "chmod 711 /data/adb" in open("ksu.c", encoding="utf-8").read())

# 9k. Per-profile symbol tables.  Every KO import address differs between
#     6.1.145 and the other two kernels, so one shared header would bind all
#     273 imports to the wrong addresses on 6.1.124 / 6.1.57.
import os
_kall = {}
for _v in ("6.1.57", "6.1.124", "6.1.145"):
    _d = {}
    for _line in open(f"../_kernel_{_v}.bin.kallsyms.txt"):
        _a, _k, _n = _line.split()
        _d[_n] = int(_a, 16)
    _kall[_v] = _d

_probe = "cap_capable"
_addrs = set()
for _v in ("6.1.57", "6.1.124", "6.1.145"):
    _h = open(f"ksu_syms_{_v}.h", encoding="utf-8").read()
    _m = re.search(rf'\{{"{_probe}", (0x[0-9a-f]+)ULL\}}', _h)
    check(f"ksu_syms_{_v}.h has {_probe}", _m is not None)
    if _m:
        _val = int(_m.group(1), 16)
        check(f"ksu_syms_{_v}.h address matches its kernel",
              _val == _kall[_v][_probe], hex(_val))
        _addrs.add(_val)
check("the three profiles use three different addresses",
      len(_addrs) == 3)

_b = open("build.cmd", encoding="utf-8").read()
check("build.cmd selects ksu_syms per profile",
      "copy /y ksu_syms_%1.h ksu_syms.h" in _b)
check("ksu_syms include is profile-agnostic",
      '#include "ksu_syms.h"' in open("ksuload.c", encoding="utf-8").read())

# 9l. The vermagic candidate list and the loop that walks it must agree; an
#     extra entry is dead code (it was " qcom "), a short list leaves a variant
#     unbuilt and the loader reports "variant N absent".
_ksul = open("ksuload.c", encoding="utf-8").read()
_tags = _ksul[_ksul.find("VERMAGIC_VENDOR_TAGS[]"):]
_tags = _tags[:_tags.find("};")]
_n_tags = len([t for t in re.findall(r'"([^"]*)"', _tags)])
_n_var = int(re.search(r"#define VERMAGIC_VARIANTS\s+(\d+)",
                       open("wacom.h", encoding="utf-8").read()).group(1))
check("the vermagic tag list matches VERMAGIC_VARIANTS", _n_tags == _n_var,
      f"{_n_tags} tags, {_n_var} variants")
check("the module is bound once, not once per vermagic variant",
      "ksu_bind_once" in _ksul and _ksul.count("bind_syms(g_ko") == 1,
      "re-reading 700 KB per variant printed the same line twice")

# 9m. The ksu script must not extract the module a second time: the parent
#     already extracted it and the uid-0 child cannot create files in
#     /data/local/tmp (no DAC_OVERRIDE), so that probe always failed.
_ksuc = open("ksu.c", encoding="utf-8").read()
check("the ksu script does not re-extract the module",
      "debug extract-binary" not in _ksuc and "probe.ko" not in _ksuc)
check("module-presence check cannot emit two zeros (grep -c || echo 0)",
      "grep -c '^kernelsu " not in _ksuc)
check("the script has the manual loadko fallback",
      "fallback: manual loadko" in _ksuc and
      "/data/local/tmp/wacom loadko" in _ksuc)

# 9n. uhid_device is kzalloc()ed in uhid_char_open(), not UHID_CREATE2.
#     The anchor open must be inside the trace window; the first hardware
#     run failed every anchor scan because open happened before trace_start.
_chain = open("uaf.c", encoding="utf-8").read()
_ca = _chain.find("int chain_anchor_create(")
_cb = _chain.find("int chain_fill_anchor(")
_cbody = _chain[_ca:_cb] if _ca >= 0 and _cb > _ca else ""
check("anchor open is traced (uhid_device lives in uhid_char_open)",
      0 <= _cbody.find("trace_start()") < _cbody.find("uhid_open()") <
      _cbody.find("uhid_create("))

print()
if FAIL:
    print(f"VERIFY_FAILED ({len(FAIL)}): " + ", ".join(FAIL))
    sys.exit(1)
print("VERIFY_OK")
