# RootMyZ9Turbo

> [!CAUTION]
> This repository is a PoC / UI and payload implementation intended for testing on devices you own or are authorized to access.
> This repository is provided "as is", without warranty of any kind, and I am not responsible for any damage or issues caused by using this tool.

Android app with Timer (CVE-2026-98260), Wacom (CVE-2026-99491) and
Histogram (CVE-2026-99235) root backends for Vivo/iQOO PD2352/V2352 devices.
Requires an installed SU manager and either Shizuku running as shell (uid
2000) or the app's local ADB client. The app ships ARM64 Timer, Wacom and
Histogram binaries for the existing 6.1.57/6.1.124/6.1.145 kernel mapping.

Tested: **OS4** `14.0.18.7.W10.V000L1` | **OS5** `15.1.14.0.W10.V000L1` | **OS6** `16.2.17.0.W10.V000L1`

Features: manager selection, safemode, Timer/Wacom root execution, diagnostics, log export,
Appearance customization, and About. Kernel profile editing, offsets extraction and OTA parsing are not
part of this app.

## Appearance

Open **Advanced → Appearance** to choose the default AMOLED black background,
animated Aurora, or a custom image/video through one media chooser. The app uses
dark Miuix colors and light status bar icons. Existing animated mesh preferences
migrate to Aurora. Selected media retains document URI read access across restarts.

The crop screen has a standard header and a contained preview matching the full
app viewport's aspect ratio. Pan, pinch, reset, or adjust zoom, then apply to save.
Cancel leaves the current selection unchanged.

Card opacity, backdrop blur, background dim, corner radius, and glass border
update immediately through native Miuix preference controls, with a live card
preview. Video volume starts muted; playback pauses while the app is in the
background and releases resources when removed. Reset restores AMOLED black and
the default card settings.

Video uses native playback and shared hardware backdrop rendering for card blur.
Device testing is still needed to assess media compatibility, visual alignment,
and performance. Unreadable media shows an error and uses the default background.

## Build and verify

```powershell
.\gradlew.bat :app:testDebugUnitTest :app:lintDebug :app:assembleRelease --no-configuration-cache
```

Uses the existing Android SDK configuration in ignored `local.properties` and
JDK 25 toolchain. APKs are under `build/app/outputs/apk/release/`.

## Runtime

- `TimerViewModel` and `TimerRepository` coordinate the selected backend through
  Shizuku or the local ADB client.
- `TimerUserService` stages the selected Timer/Wacom asset and resolves ksud.
- A root manager must be selected explicitly; an unavailable selection is not
  replaced automatically by a different installed manager.
  The native script also requires the app-written `su_manager_pkg` and
  `ksud_path`; it has no default package or daemon-discovery fallback.
- The picker only checks for `libksud.so` by filename. Use Show all apps for a
  manager with a renamed payload; binary inspection happens only when running
  the selected manager.
- `KsudLibrary` prefers `libksud.so`; otherwise it requires one matching
  ARM64 ELF payload before copying it to `/data/local/tmp/ksud`.
- The temporary ksud is removed after each run, including failures/timeouts.
  The native script waits for the payload's `late-load` processes to finish
  before reporting the loaded result, because late-load may daemonize.
  Long-lived subcommands such as `sulogd` do not block completion or cleanup.
- Native completion uses a unique per-run file passed by `TIMERZ9_COMPLETION_PATH`.
  The holder writes one binary byte (1) at completion; the app then requires a
  positive kernel version from the selected ksud's read-only `debug version`
  query. Log messages never decide success or failure. Completion files are
  removed after monitoring; late native exits cannot recreate them.
- Native helpers carry a `tzh-<owner PID>` name. When the run parks or finishes,
  it sends SIGKILL only to its own helpers. The credential holder stays alive;
  held zombies are not reaped. Each helper also exits on its own once the
  process that owns its address space dies, so a finished plant cannot leave a
  process spinning.
- Executables are installed by temporary-file rename. Manager/debug preferences
  retain their existing storage key; existing saved user documents are untouched.
- Picked log folders use their persisted document-tree URI, including primary
  storage folders outside Download. The default is `Download/RootMyZ9Turbo-log`,
  written through MediaStore. Saved legacy defaults without a document-tree URI
  resolve to this folder; explicit custom folders remain selected and existing
  files stay in place. Export archives use `rootmyz9turbo-` filenames and identify
  the selected Timer/Wacom payload inside; native `.log` filenames identify it too.
  Re-select a folder saved by older builds once to retain its URI permission.
- Build 6 uses Timer-only AIDL and a new service component, replacing ignored
  CPU/profile/force-attack arguments and the obsolete status callback.

Native source is maintained separately at branch `timer-native`. The packaged
binaries are built by `timer-native/build-timer.cmd`, which publishes each
binary straight into `app/src/main/assets`; `TimerAssetTest` fails the build if
a payload is missing, truncated or duplicated across profiles. Kernel offsets
are unchanged. Content detection and host tests do not validate an on-device
exploit run.

The UI derives from GhostLock; upstream attribution and license links remain
in About. See [changelog](docs/project-changelog.md).

## Root mode

The **Root mode** menu on the main screen selects the backend:

- **CVE-2026-98260** — original Timer backend.
- **CVE-2026-99235 (experimental)** — Histogram backend.
- **CVE-2026-99491 (default)** — Wacom backend.

The selected mode is saved locally. Upgrading from an older build migrates the
former experiment switches to the matching root mode.

## CVE-2026-99491

CVE-2026-99491 is implemented in the app through the Wacom backend.
Testing on the supported devices has shown an approximately **100% root success
rate**, with **no kernel panics observed**.

**Root mode → CVE-2026-99491 (default)** is selected by default.
It runs in place without requiring a reboot; choose CVE-2026-98260 to use the
original Timer backend instead.

## CVE-2026-99235

CVE-2026-99235 is implemented through the Histogram backend in
`../histogram-native`; its assets are `histogram`, `histogram-6.1.57` and
`histogram-6.1.124`. Select **Root mode → CVE-2026-99235 (experimental)** to
use it. The tracefs pre-flight (`histogram leak`) runs in fresh processes before
the full chain, and success is confirmed through the manager's `ksud debug
version`. The chain leaves parked payload holders and clears
`ok_to_free_tracepoints` until the next hard reboot.

