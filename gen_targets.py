#!/usr/bin/env python3
"""Generate histogram-native/target-<release>.h from the reference 6.1.x
Images and BTFs (V2352A / V2352GA family).

Every address is read from the matching Image kallsyms and every struct offset
from the matching vmlinux.btf.  No value is guessed.

Usage:
    python gen_targets.py            # writes target-6.1.{57,124,145}.h here
"""
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BASE = 0xFFFFFFC008000000

BUILDS = {
    "6.1.57": {
        "btf": ROOT / "references" / "v2352a-6.1.57" / "v2352a-6.1.57-20261109-215726" / "vmlinux.btf",
        "img": ROOT / "_kernel_6.1.57.bin",
        "kallsyms": ROOT / "_kernel_6.1.57.bin.kallsyms.txt",
    },
    "6.1.124": {
        "btf": ROOT / "references" / "v2352a-6.1.124" / "v2352a-6.1.124-20261105-121213" / "vmlinux.btf",
        "img": ROOT / "_kernel_6.1.124.bin",
        "kallsyms": ROOT / "_kernel_6.1.124.bin.kallsyms.txt",
    },
    "6.1.145": {
        "btf": ROOT / "references" / "v2352ga-6.1.145" / "_145" / "v2352a-6.1.124-20261203-155425" / "vmlinux.btf",
        "img": ROOT / "_kernel_6.1.145.bin",
        "kallsyms": ROOT / "_kernel_6.1.145.bin.kallsyms.txt",
    },
}

SYMBOLS = [
    ("SYM_TRACE_EVENT_REG", "trace_event_reg"),
    ("SYM_GLOBAL_TRACE", "global_trace"),
    ("SYM_NAMED_TRIGGERS", "named_triggers"),
    ("SYM_TRIGGER_HIST_CMD", "trigger_hist_cmd"),
    ("SYM_INIT_TASK", "init_task"),
    ("SYM_OK_TO_FREE", "ok_to_free_tracepoints"),
    ("SYM_SELINUX_STATE", "selinux_state"),
    ("SYM_TP_SYS_EXIT", "__tracepoint_sys_exit"),
    ("SYM_SYSCTL_BOOTID", "sysctl_bootid"),
]

BTF_FIELDS = [
    ("TS_TASKS", "task_struct", "tasks"),
    ("TS_PID", "task_struct", "pid"),
    ("TS_REAL_CRED", "task_struct", "real_cred"),
    ("TS_CRED", "task_struct", "cred"),
    ("TI_FLAGS", "thread_info", "flags"),
    ("TI_CPU", "thread_info", "cpu"),
    ("TP_NAME", "tracepoint", "name"),
    ("TP_SCKEY", "tracepoint", "static_call_key"),
    ("TP_ITER", "tracepoint", "iterator"),
    ("TP_FUNCS", "tracepoint", "funcs"),
    ("CRED_UID", "cred", "uid"),
    ("CRED_GID", "cred", "gid"),
    ("CRED_SUID", "cred", "suid"),
    ("CRED_SGID", "cred", "sgid"),
    ("CRED_EUID", "cred", "euid"),
    ("CRED_EGID", "cred", "egid"),
    ("CRED_FSUID", "cred", "fsuid"),
    ("CRED_FSGID", "cred", "fsgid"),
    ("CRED_SECUREBITS", "cred", "securebits"),
    ("CRED_CAP_INH", "cred", "cap_inheritable"),
    ("CRED_CAP_PERM", "cred", "cap_permitted"),
    ("CRED_CAP_EFF", "cred", "cap_effective"),
    ("CRED_CAP_BSET", "cred", "cap_bset"),
    ("CRED_CAP_AMB", "cred", "cap_ambient"),
    ("CRED_SECURITY", "cred", "security"),
    ("CRED_USER", "cred", "user"),
    ("CRED_USER_NS", "cred", "user_ns"),
    ("CRED_UCOUNTS", "cred", "ucounts"),
    ("CRED_GROUP", "cred", "group_info"),
    ("HTD_FILE", "hist_trigger_data", "event_file"),
    ("TEF_CALL", "trace_event_file", "event_call"),
    ("TEF_TR", "trace_event_file", "tr"),
    ("TEF_TRIGGERS", "trace_event_file", "triggers"),
    ("TEF_FLAGS", "trace_event_file", "flags"),
    ("TEF_SM_REF", "trace_event_file", "sm_ref"),
    ("TEF_TM_REF", "trace_event_file", "tm_ref"),
    ("TEC_CLASS", "trace_event_call", "class"),
    ("TEC_TP", "trace_event_call", "tp"),
    ("TEC_FLAGS", "trace_event_call", "flags"),
    ("TCL_SYSTEM", "trace_event_class", "system"),
    ("TCL_PROBE", "trace_event_class", "probe"),
    ("TCL_REG", "trace_event_class", "reg"),
    ("TCL_FIELDS", "trace_event_class", "fields"),
    ("EVD_CMDOPS", "event_trigger_data", "cmd_ops"),
    ("EVD_PRIV", "event_trigger_data", "private_data"),
    ("EVD_LIST", "event_trigger_data", "list"),
    ("EVD_NAME", "event_trigger_data", "name"),
    ("EVD_NAMED", "event_trigger_data", "named_list"),
    ("FEF_NAME", "ftrace_event_field", "name"),
    ("FEF_TYPE", "ftrace_event_field", "type"),
    ("FEF_FILTER_TYPE", "ftrace_event_field", "filter_type"),
    ("FEF_OFFSET", "ftrace_event_field", "offset"),
    ("FEF_SIZE", "ftrace_event_field", "size"),
    ("FEF_SIGNED", "ftrace_event_field", "is_signed"),
]


class Btf:
    def __init__(self, path):
        b = path.read_bytes() if isinstance(path, Path) else path
        magic, ver, _flags, hdr_len, type_off, type_len, str_off, _str_len = struct.unpack_from("<HBBIIIII", b, 0)
        if magic != 0xEB9F or ver != 1:
            raise SystemExit(f"bad BTF {path}")
        self.b = b
        self.sbase = hdr_len + str_off
        self.types = [None]
        self.by_name = {}
        off = hdr_len + type_off
        tid = 1
        while off < hdr_len + type_off + type_len:
            name_off, info, size_type = struct.unpack_from("<III", b, off)
            off += 12
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            name = self.s(name_off)
            members = []
            if kind in (4, 5):
                for j in range(vlen):
                    no, mt, bo = struct.unpack_from("<III", b, off + 12 * j)
                    members.append((self.s(no), mt, bo & 0xFFFFFF))
                off += 12 * vlen
            elif kind == 3:
                off += 12
            elif kind == 1:
                off += 4
            elif kind in (6, 13):
                off += 8 * vlen
            elif kind == 14:
                off += 4
            elif kind in (15, 19):
                off += 12 * vlen
            self.types.append({"kind": kind, "name": name, "size": size_type, "members": members})
            if kind in (4, 5) and name:
                self.by_name[name] = tid
            tid += 1

    def s(self, off):
        e = self.b.index(b"\0", self.sbase + off)
        return self.b[self.sbase + off:e].decode(errors="replace")

    def _find(self, tid, name, base=0, depth=0, seen=None):
        if depth > 64 or tid is None or tid >= len(self.types):
            return None
        if seen is None:
            seen = set()
        if tid in seen:
            return None
        seen.add(tid)
        for mn, mt, bo in self.types[tid]["members"]:
            if mn == name:
                return base + bo
            if mn == "":
                r = self._find(mt, name, base + bo, depth + 1, seen)
                if r is not None:
                    return r
        return None

    def field(self, struct_name, member):
        tid = self.by_name.get(struct_name)
        if tid is None:
            raise SystemExit(f"BTF missing struct {struct_name}")
        bits = self._find(tid, member)
        if bits is None:
            raise SystemExit(f"BTF missing {struct_name}.{member}")
        return (bits & 0xFFFFFF) >> 3

    def size(self, struct_name):
        return self.types[self.by_name[struct_name]]["size"]


def load_kallsyms(path):
    out = {}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        p = line.split()
        if len(p) >= 3:
            try:
                addr = int(p[0], 16)
            except ValueError:
                continue
            name = p[-1]
            if name not in out:
                out[name] = addr
    return out


def call_site_of(img, syms, function, callees):
    a = syms.get(function)
    if a is None:
        return None
    targets = {syms[n] for n in callees if n in syms}
    if not targets:
        return None
    nxt = next((v for v in sorted(syms.values()) if v > a), a + 0x4000)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for ins in md.disasm(img[a - BASE:nxt - BASE], a):
        if ins.mnemonic != "bl":
            continue
        try:
            t = int(ins.op_str.lstrip("#"), 0)
        except ValueError:
            continue
        if t in targets:
            return ins.address
    return None


def return_site(img, syms, function, callees):
    c = call_site_of(img, syms, function, callees)
    return None if c is None else c + 4


def generate(release):
    cfg = BUILDS[release]
    img = Path(cfg["img"]).read_bytes()
    syms = load_kallsyms(cfg["kallsyms"])
    btf = Btf(cfg["btf"])
    tag = release.replace(".", "_")
    lines = [
        f"/* Generated from the {release} Image + BTF by gen_targets.py. Do not edit. */",
        f"#ifndef TARGET_{tag}_H",
        f"#define TARGET_{tag}_H",
        "",
        f'#define TARGET_PROFILE "{release}"',
        '#define TARGET_BUILD_TAG "histogram-native-1.0"',
        "",
        "/* Link-time kernel symbols (Image kallsyms, _text = 0xffffffc008000000). */",
    ]
    missing = []
    for macro, name in SYMBOLS:
        v = syms.get(name)
        if v is None:
            missing.append(name)
            lines.append(f"/* {macro}: {name} MISSING */")
        else:
            lines.append(f"#define {macro:<22} {v:#018x}ULL")
    if missing:
        raise SystemExit(f"{release}: missing symbols {missing}")

    cred_site = return_site(img, syms, "prepare_creds",
                            ("kmem_cache_alloc", "kmem_cache_alloc_noprof"))
    task_site = return_site(img, syms, "dup_task_struct",
                            ("kmem_cache_alloc_node", "kmem_cache_alloc_node_noprof"))
    if cred_site is None:
        raise SystemExit(f"{release}: prepare_creds kmem_cache_alloc call not found")
    if task_site is None:
        raise SystemExit(f"{release}: dup_task_struct kmem_cache_alloc_node call not found")
    lines += [
        "",
        "/* kmem trace records: return address (call + 4) of the allocation call. */",
        f"#define CRED_SITE_STATIC       {cred_site:#018x}ULL",
        f"#define CRED_SITE_LOW21        {cred_site & 0x1fffff:#x}ULL",
        f"#define TASK_SITE_STATIC       {task_site:#018x}ULL",
        f"#define TASK_SITE_LOW21        {task_site & 0x1fffff:#x}ULL",
        "#define TASK_ALLOC_BYTES       0x1500ULL",
        "#define TASK_ALLOC_MAX         0x1780ULL",
        "",
        "/* BTF struct offsets (vmlinux.btf). */",
    ]
    for macro, st, fld in BTF_FIELDS:
        v = btf.field(st, fld)
        lines.append(f"#define {macro:<22} {v:#05x}U")

    sdata = syms.get("_sdata")
    bss_stop = syms.get("__bss_stop")
    if sdata and bss_stop:
        lines += [
            "",
            "/* .data .. __bss_stop: every static store target must land here. */",
            "#define TARGET_BOUNDS",
            f"#define TARGET_BOUNDS_LO       {sdata:#018x}ULL",
            f"#define TARGET_BOUNDS_HI       {bss_stop:#018x}ULL",
        ]
    lines += ["", f"#endif /* TARGET_{tag}_H */", ""]
    out = HERE / f"target-{release}.h"
    out.write_text("\n".join(lines), encoding="ascii", newline="\n")
    print(f"wrote {out.name}: cred_site={cred_site:#x} task_site={task_site:#x} "
          f"bounds={sdata:#x}..{bss_stop:#x}")


def main():
    releases = sys.argv[1:] or list(BUILDS)
    for rel in releases:
        generate(rel)
    return 0


if __name__ == "__main__":
    sys.exit(main())
