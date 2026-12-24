# LIMITES

This file documents the deliberate impossibilities and environment-dependent limits of the
GBI-Engine / GATMBYPASSID implementation. The engine never stops for a partial impossibility;
where a capability cannot be delivered as specified it is implemented as a *recorded,
non-applied plan* (ActionRecord with `applied: false` and an explanatory `error`), and the
limitation is documented here.

## Layer `net` (E4)

1. **MAC rotation via registry `NetworkAddress`.** The primary path writes the
   `NetworkAddress` string value in the driver class key matching the interface GUID
   (`NetCfgInstanceId`) using the native registry API. The adapter picks it up after a reboot
   on most drivers. No PowerShell module is required.

2. **Hostname / ComputerName.** The primary path calls `SetComputerNameExW` natively and
   mirrors the value in the registry (`ComputerName`, `ActiveComputerName`,
   `Tcpip\Parameters\Hostname`, `Tcpip\Parameters\NV Hostname`); it takes effect after a
   reboot and requires an elevated session.

3. **NetBIOS name.** Only the registry mirror (`NV Hostname`, truncated to 15 characters) can
   be staged. The real NetBIOS name changes only after a reboot.

4. **DHCP client ID.** The value is written as a string (`DhcpClientId`). On systems where the
   DHCP client ID is stored as a binary blob, the write is a best-effort registry string set;
   the authoritative `netsh interface ip set interface name=... dhcpclientid <id>` plus reboot
   is required.

5. **Watchdog.** Implemented as the registry value
   `HKLM\SOFTWARE\GBI-Engine\Watchdog`, which records the applied identity seed
   (the seed digest used for the identity). A Task Scheduler based watchdog
   (re-apply/verify on schedule) was not implemented; the registry value
   is the recorded persistence hook.

6. **Enumeration of adapters** uses the native IP Helper API (`GetAdaptersAddresses`) and maps
   each physical NIC to its registry class key (`NetCfgInstanceId`) and connection name. A
   PowerShell `Get-NetAdapter` fallback remains for unusual systems.

## Layer `sys` (E7)

1. **MachineGuid.** The registry value is written; the live identity changes only after a
   reboot (or a `Restart-Computer` driven by the user).

2. **InstallDate** is a DWORD in the current read path; on real Windows it is often a
   REG_BINARY value, so the read may report "missing" on stock systems.

## Layer `hw` (E7/E8)

1. **Volume serial (C:).** Changing the volume serial requires Sysinternals `volumeid.exe`
   (not bundled) or third-party tools, or a disk replacement + reboot. The layer records the
   target serial and a staged (not applied) action.

2. **SMBIOS / firmware values** (SystemInformation, BIOS vendor/version, board manufacturer/
   product, GPU name, BIOS serial) are read from registry and native raw SMBIOS
   (`GetSystemFirmwareTable`, with WMI fallback). Writing registry-facing
   SystemInformation values only affects userland tools that read the registry; real SMBIOS
   requires a kernel driver.

3. **Kernel driver shim (SMBIOS/disk serial spoof)** is staged as a plan only: it requires a
   test-signed driver, Secure Boot disabled, and explicit user installation.

## Vault (E9)

1. **DPAPI key derivation.** The AES-GCM key is derived by round-tripping a fixed secret
   through DPAPI (`CryptProtectData`/`CryptUnprotectData`). If DPAPI is unavailable (non-Windows
   hosts), the code falls back to a machine-derived key (weaker, still obfuscated at rest).
   The fallback is recorded here deliberately.

## Environment

* Registry access, adapter discovery (IP Helper), volume serial (`GetVolumeInformationW`)
  and BIOS serial (raw SMBIOS) use native Win32 APIs; PowerShell is no longer spawned on the
  normal status/apply/harness path. It remains only as a fallback for unusual systems.
* Elevation is detected via `GetTokenInformation(TokenElevation)`; registry writes and the
  hostname rename require an elevated session and are recorded as not applied otherwise.
* Double-clicking the exe launches the tray (UAC elevation) and rotates identity on startup;
  double-clicking the tray icon rotates again, and a second launch of the exe signals the
  running tray through a named event. Right-click opens the tray menu. `--tray` starts a
  diagnostic tray without elevation or automatic changes.

## Build

`cargo test --all-targets`, `--selftest`, and `cargo build --release` pass in this
environment. The GNU target (`x86_64-pc-windows-gnu`) needs MinGW binutils
(`dlltool`/`ld`/`windres`/`ar`) on PATH or in `C:\mingw64\bin`; `build.rs` and the
build command handle this. MinGW 16.2 links a default manifest in addition to `app.manifest`;
the harmless `.rsrc merge failure` linker warning is suppressed with `#![allow(linker_messages)]`.
