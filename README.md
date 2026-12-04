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
6. **Capability endgame.** The fixed switch word can only produce
   `0x000e000500c0`, which is not enough for `ksud late-load`
   (`CAP_SYS_ADMIN` for `setns`/`kptr_restrict`, `CAP_DAC_OVERRIDE` for
   `/data/local/tmp` 0771).  The EV_PWR chain writes `cap_bset =
   0x01ffffffffff`; a direct zero store at `cap_effective` removes the two
   bytes the unaligned bset store spills there, so the next `execve()`
   rebuilds permitted/effective from the full set.
7. **Module load.** Two routes:
   - **Full-cap path (preferred):** `ksud late-load` runs first and loads the
     manager's own `kernelsu.ko` itself.  It lowers `kptr_restrict`, binds
     kallsyms, replaces the vendor vermagic from `/dev/kmsg` and calls
     `init_module()`.  This is the timer-native flow and needs no offline
     symbol table.
   - **Fallback:** if the EV_PWR chain did not land, the parent's
     pre-extracted, symbol-bound `ksu_patched.ko.N` is loaded with
     `wacom loadko`, and `ksud late-load` only installs.
8. **Userspace install.** `ksud late-load` performs install, features, policy
   and the manager restart; `chmod 711 /data/adb` keeps mksh's `su` PATH
   lookup working.
9. **Enforcing restored.**

## Full-capability EV_PWR chain

The pad report only carries `EV_SW`, so the direct path cannot choose a new
`input_value`.  The chain reuses the same UAF to build a fake input-handle
path inside a second uhid device's `input_buf`:

```
reclaimed touch input_dev (EV_SW)
  -> grab = H (fake input_handle in the anchor input_buf)
  -> H->handler = P (fake input_handler, event = input_inject_event)
  -> H->dev = D (fake input_dev in the anchor, evbit = EV_PWR)
  -> D->vals = target
  -> input_event_dispose() writes {EV_PWR, code, value}
```

`max_vals = 2` makes the pad's EV_SW event flush the pre-filled EV_PWR value
at `vals[0]`; the EV_SW/SYN tail is dropped by D's `evbit`.  One write at
`cred + CRED_CAP_BSET - 2` with `{0xffff, 0x01ffffff}` produces
`cap_bset = 0x01ffffffffff`.  The anchor's `uhid_device` base is read from
the `kmalloc` record of size 9272/alloc 16384 in the anchor-create window;
if that record is missing, the chain is skipped and the proven limited-cap
fallback runs.

The anchor base is the `struct uhid_device` allocated by `uhid_char_open()`,
not by `UHID_CREATE2`; the `open("/dev/uhid")` must therefore be inside the
trace window.  The first hardware run returned `hits=0` for every attempt
until this was fixed.  `scan_uhid_dev()` matches the 9272-byte request and
16384-byte kmalloc-16k allocation, and requires exactly one hit.

The chain gives functional `CapPrm/CapEff/Bnd = 0x1ffffffffff` after the
`execve()` of the script.  `CapInh`/`CapAmb` stay 0; the exact five-field
`0x1ffffffffff` layout needs a forged cred (the timer-native/realcred
endgame), which is a separate, larger port.

Status: the full-cap chain is measured on hardware (anchor base found,
`cap_bset = 0x01ffffffffff`, `ksud late-load` loaded the module,
`modules_loaded=1`).  The fallback path remains for chain misses and one
KernelSU 3.3.1 daemon quirk: `late-load` can keep a process whose cmdline is
still `late-load` after the module is Live, so the completion wait is bounded
to 15s and the app confirms the kernel afterwards.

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

The direct switch-word path produces `CapPrm/CapEff/CapBnd =
0x0e000500c0`: `CAP_SYS_MODULE`, `CAP_SYS_CHROOT`, `CAP_MAC_ADMIN`,
`CAP_SYSLOG`, `CAP_WAKE_ALARM`, plus the shell's own
`SETUID/SETGID/SYS_NICE`.  That is enough for `finit_module`, but not for
`ksud late-load`: it lacks `CAP_SYS_ADMIN` (`setns`, `kptr_restrict`) and
`CAP_DAC_OVERRIDE` (`/data/local/tmp` 0771).  The store's fixed pattern
(`05 00 0e 00 <00|01> 00 00 00`) cannot reach `0x1ffffffffff` by field
stamping.

The EV_PWR chain above is therefore the primary path: it writes
`cap_bset = 0x01ffffffffff` and the next `execve()` gives the shell/ksud
`CapPrm/CapEff/Bnd = 0x1ffffffffff`.  `CapInh` and `CapAmb` remain 0; that
is sufficient for capable() checks.  When the chain cannot be armed, the
limited-cap fallback still loads the module with `finit_module`.

## Loading the module

With the full-capability chain the normal path is the manager's own
`ksud late-load`:

1. the parent opens the permissive window;
2. the uid-0 child has `cap_bset = 0x01ffffffffff`, so it has
   `CAP_SYS_ADMIN` for `setns(1)` and for writing `kptr_restrict=1`,
   `CAP_DAC_OVERRIDE` for `/data/local/tmp`, `CAP_SYS_MODULE` for
   `init_module`, and `CAP_MAC_ADMIN` for the policy;
3. `ksud late-load --allow-shell --package-name <pkg>` extracts its own
   `android14-6.1_kernelsu.ko`, lowers `kptr_restrict`, reads kallsyms,
   binds the imports, replaces the vendor vermagic from `/dev/kmsg` and
   calls `init_module()`;
4. since the module is now Live, the rest of late-load is install,
   features, policy and manager restart.

This is the timer-native flow: no offline symbol table, no manual
`loadko` in the success path.

The fallback path is retained for boots where the EV_PWR chain cannot be
armed.  The measured failure that made it necessary:

```
[ksu] module extract FAILED in /data/local/tmp
[ksu] late-load rc=0
[ksu] modules_after=0
```

The uid-0 child without `DAC_OVERRIDE` cannot create files in
`/data/local/tmp` 0771; ksud reports success anyway.  In that case the
parent (uid 2000, owns the directory) extracts the KO, binds every
`SHN_UNDEF` import from `ksu_syms_6.1.145.h` (`kptr_restrict` blocks ksud's
lookup), rewrites `.modinfo`, and the child calls
`finit_module(fd, "allow_shell=1", 0)` before late-load only installs.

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
