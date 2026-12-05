# wacom-native - CVE-2026-99491 for vivo/iQOO PD2352 and PD2507

Native backend for the wacom HID sibling `touch_input` use-after-free on the
Z9 Turbo family (6.1) and the Z10 Turbo+ (6.6).  The chain gives the uid-0
child a full bounding set and lets the manager's own `ksud late-load` load
KernelSU.

| binary | kernel |
|---|---|
| `wacom` | `6.1.145-android14-11-maybe-dirty` |
| `wacom-6.1.124` | `6.1.124-android14-11-maybe-dirty` |
| `wacom-6.1.57` | `6.1.57-android14-11-maybe-dirty` |
| `wacom-6.6.127` | `6.6.127-android15-8-...` (Z10 Turbo+, PD2507) |

```powershell
.\build.cmd              # NDK 29; publishes into ..\TimerZ9Turbo-src\app\src\main\assets\
python verify_wacom.py   # host-side checks; no device needed
```

`build.cmd` compiles each profile against its own `target-<release>.h`.

## The chain

```
probe      read-only readiness check
leak       KASLR slide only, no UAF
write      one UAF bootstrap + one verified store into sysctl_bootid
run        full chain: cred patch, EV_PWR caps, selinux window, ksud late-load
```

`run` performs, in order:

1. **Calibrate.** Enlarge the trace ring, enable kmem events (verified by
   effect), then read the `do_timer_create` call site out of the ring to get
   the KASLR slide.
2. **Cred discovery.** Fork a child that execs itself and read its committed
   `cred` and `task_struct` from the kmem ring.
3. **vr.ko disarm.** Three zero stores: `thread_info.flags`, the tagB slot, and
   `__tracepoint_sys_exit.funcs`.
4. **Cred patch.** Four zero stores clear uid/gid, suid/sgid, euid/egid,
   fsuid/fsgid; one more clears `securebits` (and `cap_inheritable` on 6.1).
5. **Full caps.** The EV_PWR chain writes `cap_bset = 0x01ffffffffff`; one
   zero store clears `cap_effective`, so `execve()` rebuilds
   permitted/effective exactly from the full bounding set.
6. **SELinux window.** 6.1: one zero word ending on
   `selinux_state.enforcing` (`state - 7`), leaving `initialized = 1`.
   6.6: no `checkreqprot`, and `security_sid_to_context_core()` tests
   `initialized` bit 0. The EV_PWR chain writes
   `16 00 01 00 00 00 00 00` at `state - 1`: `enforcing = 0`,
   `initialized = 1`. The old EV_SW word wrote `0x0e` (bit 0 clear), which
   made SELinux treat the policy as unloaded.
7. **KernelSU.** The staged script runs the selected manager's
   `ksud late-load --allow-shell --package-name <pkg>`.  It lowers
   `kptr_restrict`, binds kallsyms, replaces the vendor vermagic from
   `/dev/kmsg`, calls `init_module()`, installs `/data/adb`, applies policy
   and restarts the manager.
8. **Enforcing restored.**

If step 5 fails, the run aborts.  There is no offline KO binder and no
`loadko` fallback.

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

1. the touch `input_dev` allocation - `req == 1616` on 6.1 / `1632` on 6.6,
   `alloc == 2048`
2. a spray allocation at **that exact pointer** - `req == 2048`, `alloc == 2048`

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
the `kmalloc` record of size 9272 (6.1) / 9264 (6.6), alloc 16384, in the
anchor-open window; if that record is missing, the chain aborts the run.

The anchor base is the `struct uhid_device` allocated by `uhid_char_open()`,
not by `UHID_CREATE2`; the `open("/dev/uhid")` must therefore be inside the
trace window.

The chain gives functional `CapPrm/CapEff/Bnd = 0x1ffffffffff` after the
`execve()` of the script.  `CapInh`/`CapAmb` stay 0; that is sufficient for
`capable()` checks.  The exact five-field layout would require a forged cred
and is deliberately not part of this tree.

## Loading KernelSU

With the full bounding set the normal path is the manager's own `ksud`:

1. the parent opens the permissive window;
2. the uid-0 child has `CAP_SYS_ADMIN` (setns, `kptr_restrict`),
   `CAP_DAC_OVERRIDE` (`/data/local/tmp`), `CAP_SYS_MODULE` (`init_module`)
   and `CAP_MAC_ADMIN`;
3. `ksud late-load --allow-shell --package-name <pkg>` extracts its own
   `android14-6.1_kernelsu.ko` (or `android15-6.6_kernelsu.ko` on the Z10),
   lowers `kptr_restrict`, reads kallsyms, binds the imports, replaces the
   vendor vermagic from `/dev/kmsg` and calls `init_module()`;
4. the script waits for `kernelsu` in `/proc/modules`, polls
   `ksud debug version` for a positive `Kernel Version`, restores Enforcing
   and exits.

`late-load` double-forks; its launcher returning does not mean its optional
scripts are done.  The script waits on the kernel state (`/proc/modules`), not
on the daemon PID.  The app then confirms with `ksud debug version`; userspace
scripts may continue in the background.

No offline symbol table is used.  `kptr_restrict=2` is handled by the full
`CAP_SYS_ADMIN` and the manager's own kallsyms pass.

## Safe mode

`wacom run safemode` writes a `disable` marker into every
`/data/adb/modules/*` directory before ksud loads, exactly as the timer backend
does.

## vr.ko

`vr.c` performs the three zero stores timer-native uses: `task+0x00` (work bit +
tag A), `task+0x28` (tag B, inside the 48-byte `thread_info`), and
`__tracepoint_sys_exit+TP_FUNCS` (`+0x40` on 6.1, `+0x48` on 6.6).  `vr.ko`
cannot be removed without unlocking the bootloader.

## Measured caveats

- **tracefs after a fresh boot.** Runs at uptime 55s/63s/69s failed at
  `trace_enable` while one at 74s succeeded with the same binary, so the wait is
  bounded by wall-clock (up to 8s) instead of a fixed retry count.  The app
  keeps the boot-uptime cooldown enabled for this backend too.
- **One run per boot.** A second plant on the same boot reuses stale slab state.
- **A missed reclaim aborts the run** rather than firing blind.
- **Full caps are mandatory.** If the EV_PWR chain fails, the script aborts;
  there is no limited-cap fallback.

## Manager support

The module always comes from the APK of the manager actually selected; the
script takes `ksud` from the app-written `ksud_path`.  Tested with SukiSU
(Nova 3.0.0), KernelSU (weishu 3.3.1), and FinaSU 1.8.2 (`me.yuki.fina`,
Z10 Turbo+).  The manager must ship the matching `kernelsu.ko` asset
(`android14-6.1` or `android15-6.6`) and a ksud that supports `late-load`.

## License

GPL-2.0-only.  Ported from `New CVE/CVE-2026-99491` (GPL-2.0) by woshigenm, with
the `w61258` and `realcred` chains as references.
