# wacom-native — CVE-2026-99491 for vivo/iQOO PD2352

Native backend for the wacom HID sibling `touch_input` use-after-free on the
three Z9 Turbo kernels.  **Verified on hardware**: the chain loads KernelSU and
`su -c id` returns `uid=0 context=u:r:ksu:s0`.

| binary | kernel |
|---|---|
| `wacom` | `6.1.145-android14-11-maybe-dirty` |
| `wacom-6.1.124` | `6.1.124-android14-11-maybe-dirty` |
| `wacom-6.1.57` | `6.1.57-android14-11-maybe-dirty` |

```powershell
.\build.cmd              # NDK 29; publishes into ..\TimerZ9Turbo-src\app\src\main\assets\
python verify_wacom.py   # 100 host-side checks; no device needed
python gen_syms.py       # regenerates the per-kernel symbol headers (needs adb)
```

`build.cmd` compiles each profile with its own `target-<release>.h` **and**
`ksu_syms_<release>.h`; see [The symbol tables are per kernel](#the-symbol-tables-are-per-kernel).

## The chain

```
probe      read-only readiness check
leak       KASLR slide only, no UAF
write      one UAF bootstrap + one verified store into sysctl_bootid
run        full chain: cred patch, selinux window, module load, ksud install
```

`run` performs, in order:

1. **Calibrate.** Enlarge the trace ring, enable kmem events (verified by
   effect, not by the trigger's return value — that value is meaningless on this
   ROM), then read the `do_timer_create` call site out of the ring to get the
   KASLR slide.
2. **Cred discovery.** Fork a child that execs itself and read its committed
   `cred` and `task_struct` from the kmem ring.
3. **vr.ko disarm.** Three zero stores: `thread_info.flags`, the tagB slot, and
   `__tracepoint_sys_exit.funcs`.
4. **Cred patch.** Four zero stores clear uid/gid, suid/sgid, euid/egid,
   fsuid/fsgid.
5. **SELinux window.** One zero word ending on `selinux_state.enforcing`
   (`state - 7`), leaving `initialized = 1`.
6. **Module load.** The parent extracts the manager's own `kernelsu.ko`, binds
   its imports and rewrites `.modinfo`; the uid-0 child calls `finit_module`.
7. **Userspace install.** `ksud late-load` runs *after* the module is Live, so
   it only performs install, features, policy and the manager restart.
8. **Enforcing restored.**

## Why every store is oracle-gated

Freeing the touch `input_dev` and reclaiming its kmalloc-2k slot with an skb
payload gives a fake device; the pad's next report makes
`input_event_dispose()` store the 8-byte `input_value` at `vals[num_vals++]`.
`vals` is attacker-controlled, so that is an arbitrary 8-byte store.

**A missed reclaim is not a failed write, it is a write into a live object.**
The dangling pointer then resolves to whatever now owns the chunk, and if that
object's `evbit` bit 5 is set the kernel writes eight bytes at *its* `vals`
pointer.  That is what broke applications on the earlier port.

So `trace.c` reads all eight per-CPU buffers and requires two records:

1. the touch `input_dev` allocation — `req == 1616`, `alloc == 2048`
2. a spray allocation at **that exact pointer** — `req == 2048`, `alloc == 2048`

The allocation is not attributable to our pid: `uhid_dev_create2` only queues a
work item, and `hid_add_device -> wacom_probe -> wacom_register_inputs` runs in
`uhid_device_add_worker` on a kworker.  The oracle therefore collects every
1616/2048 record in a window that closes **before the pad is created**, and asks
the spray which one it now owns.  A live `input_dev` is never handed out of the
allocator, so a reallocated candidate can only be the touch.

Only then is the pad report sent.  Otherwise the run aborts with
`reclaim NOT confirmed` and nothing is written.

The spray sockets must stay open across the report: they are the only thing
keeping the fake `input_dev` alive.  `uaf_disarm()` closes them, and
`write_store()` only reaches it after the report.

## Capabilities, and the measured limits

The child ends up with `CapPrm/CapEff/CapBnd = 0x0e000500c0`:
`CAP_SYS_MODULE`, `CAP_SYS_CHROOT`, `CAP_MAC_ADMIN`, `CAP_SYSLOG`,
`CAP_WAKE_ALARM`, plus the shell's own `SETUID/SETGID/SYS_NICE`.

That is enough for `finit_module` — `__arm64_sys_finit_module` gates on
`capable(CAP_SYS_MODULE)` (`movz w0,#16`) — but **not** to reach 41-bit full
capabilities.  The store emits one fixed pattern
(`05 00 0e 00 <00|01> 00 00 00`), so `0x1ffffffffff` is unreachable by field
stamping.  `timer-native` gets it another way: its fake-cred path writes a whole
forged cred into a reclaimed order-1 page and swaps `task->cred`; this chain
reclaims a single kmalloc-2k object, not a page.

## Loading the module

`ksud late-load` cannot do it here, and the reason is measured:

```
[ksu] module extract FAILED in /data/local/tmp
[ksu] late-load rc=0
[ksu] modules_after=0
```

The uid-0 child has no `DAC_OVERRIDE`, and `/data/local/tmp` is `0771
shell:shell`, so it cannot create the module file ksud tries to write; ksud
reports success anyway.  This tree follows `w61258` instead:

1. the **parent** (uid 2000, owns the directory) extracts
   `android14-6.1_kernelsu.ko` from the selected manager's APK
2. every `SHN_UNDEF` import is bound to this kernel's kallsyms address from
   `ksu_syms_6.1.145.h` (`kptr_restrict` blocks ksud's own lookup)
3. `.modinfo` gets a correct vermagic
4. the child calls `finit_module(fd, "allow_shell=1", 0)`

### The vermagic trick

This vendor kernel appends a tag that `uname()` does not report:

```
"6.1.145-android14-11-maybe-dirty SMP preempt mod_unload modversions aarch64 vivo "
```

The manager's module is built for `6.1.166-dirty`, and its `__versions` section
is empty, so `same_magic()` does a full `strcmp` and refuses with **ENOEXEC**.
The loader stages two variants — release alone, then release plus ` vivo ` —
and stops at the first the kernel accepts.  No vendor string is hardcoded in the
failure path: a wrong guess costs one `ENOEXEC` and the next variant is tried.

### Manager coverage

The symbol table is the union of the four managers available here, so any of
them can be selected in the app without touching code:

| manager | module | imports | missing |
|---|---|---|---|
| SukiSU Nova 3.0.0 | 700432 | 259 | 0 |
| KernelSU (weishu) 3.3.1 | 459880 | 244 | 0 |
| BakaSU 4.2.0-rc3 | 542304 | 249 | 0 |
| KernelSU-Next 3.4.2 | 590976 | 244 | 0 |

The module always comes from the APK of the manager that is actually selected;
only the symbol table is shared.  A manager whose module imports something
outside the 273 entries is refused with `missing=N` and the names listed — it is
never loaded half-bound.

## The symbol tables are per kernel

`ksu_syms_<release>.h` holds the **addresses**, and those are per build: all 273
of them differ between 6.1.145 and either of the other two.

```
$ python - <<'EOF'
for ver in ('6.1.57','6.1.124','6.1.145'): ...
EOF
symbols whose address differs from 6.1.145:
  6.1.57 : 273/273
  6.1.124: 273/273
```

So a single shared header would bind every import to the wrong address on
6.1.124 and 6.1.57 and the kernel would refuse the module (or panic).
`build.cmd` therefore copies both headers per profile before each compile:

```
copy /y target-%1.h     target.h      >nul
copy /y ksu_syms_%1.h   ksu_syms.h    >nul
```

and `ksuload.c` includes `ksu_syms.h`.  `verify_wacom.py` fails the build if the
three headers do not carry three different addresses.

### Regenerating after an OTA

Run this whenever `uname -r` changes, or when a manager has to be added:

```powershell
# 1. dump the new kernel's symbol table
python ..\_kallsyms.py ..\_kernel_<release>.bin

# 2. collect every manager's kernelsu.ko and emit one header per kernel
python gen_syms.py

# 3. check the profiles still agree on struct offsets
python check_profiles.py      # if present
python verify_wacom.py
.\build.cmd
```

`gen_syms.py` needs the device attached: the ksud binaries are ARM and cannot
run on the host, so it extracts each manager's module on the device with
`ksud debug extract-binary android14-6.1_kernelsu.ko` and pulls the result back.
Managers are discovered from `pm list packages` plus every APK under
`..\RootManager`.  Use `--kernel <release>` to regenerate a single profile.

It prints `missing=N` with the offending names when a module imports a symbol
this kernel does not export; that manager will be refused at load time rather
than partially bound.


## Safe mode

`wacom run safemode` writes a `disable` marker into every
`/data/adb/modules/*` directory before ksud loads, exactly as the timer backend
does.

## vr.ko

`vr.c` performs the three zero stores timer-native uses: `task+0x00` (work bit +
tag A), `task+0x28` (tag B, inside the 48-byte `thread_info`), and
`__tracepoint_sys_exit+0x40`.  `vr.ko` cannot be removed without unlocking the
bootloader.

## Measured caveats

- **tracefs after a fresh boot.** Runs at uptime 55s/63s/69s failed at
  `trace_enable` while one at 74s succeeded with the same binary, so the wait is
  bounded by wall-clock (up to 8s) instead of a fixed retry count.  That is why
  the app keeps the boot-uptime cooldown enabled for this backend too: the
  tracefs window is the one part of the chain that is unreliable immediately
  after boot.  The chain itself needs no reboot afterwards.
- **One bootstrap per boot.** A second plant on the same boot reuses stale slab
  state.
- **A missed reclaim aborts the run** rather than firing blind.  On the recorded
  hardware run this happened once (`reclaim NOT confirmed`) and the next attempt
  succeeded.

## Manager support

Tested on hardware with **SukiSU (Nova 3.0.0)** and **KernelSU (weishu 3.3.1)**.
BakaSU and KernelSU-Next modules are in the symbol union and bind with 0 missing
imports, but they were not run end to end.  Another manager may import a symbol
outside the table (refused with `missing=N`) or behave differently in
`late-load`; report it to @Koskori on Telegram.

## License

GPL-2.0-only.  Ported from `New CVE/CVE-2026-99491` (GPL-2.0) by woshigenm, with
the `w61258` and `realcred` chains as references.
