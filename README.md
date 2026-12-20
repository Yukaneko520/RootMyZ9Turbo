# RootMyZ9Turbo

Android root app for **Vivo/iQOO PD2352/V2352**, with three ARM64 backends.

> [!CAUTION]
> For testing on devices you own or are authorized to access. Provided “as is,” without warranty. Use at your own risk.

## Supported devices and builds

**Device family:** Vivo/iQOO PD2352/V2352 (PD2352M/V2352GA)
**Supported kernel profiles:** `6.1.57`, `6.1.124`, `6.1.145`

| OriginOS | Tested builds                                  |
| -------- | ---------------------------------------------- |
| OS4      | `14.0.18.7.W10.V000L1`                         |
| OS5      | `15.1.14.0.W10.V000L1`                         |
| OS6      | `16.2.17.0.W10.V000L1`, `16.2.18.0.W10.V000L1` |

## Root backends

| CVE            | Backend   | Status                          |
| -------------- | --------- | ------------------------------- |
| CVE-2026-98260 | Timer     | Original backend                |
| CVE-2026-99491 | Wacom     | Default; runs without rebooting |
| CVE-2026-99235 | Histogram | Experimental                    |

Select a backend through **Root mode** on the main screen. Your selection is saved locally.

Project testing of the Wacom backend on supported devices reports approximately **100% root success**, with **no kernel panics observed**. These results do not guarantee success on every device or build.

The experimental Histogram backend leaves payload holders and modified tracing state until the next hard reboot.

## Requirements

- An installed, explicitly selected SU manager.
- Either **Shizuku running as shell (UID 2000)** or the app’s **local ADB client**.

## Features

- Root backend and SU manager selection.
- Safemode, diagnostics, and log export.
- AMOLED black, animated Aurora, and custom image/video backgrounds.
- Adjustable card opacity, blur, dimming, corners, and borders.

Root success is verified through the selected manager’s KernelSU kernel-version query. Temporary `ksud` files are cleaned up after each run, including failures and timeouts.

Kernel profile editing, offset extraction, and OTA parsing are outside the app’s scope.

The UI derives from **GhostLock**. Upstream credits and license links remain in **About**. See the [changelog](docs/project-changelog.md).
