# GATMBYPASSID / GBI-Engine — código fuente

## ¿En qué está hecho?

**Rust** (edición 2021), con APIs nativas de Windows. No es C# WinForms, C# WPF,
PowerShell, AutoIt ni Python: es la opción **“otro: Rust”**.

- Interfaz de bandeja: crates `tray-icon` (0.14) y `muda` (0.13) sobre Win32.
- API de Windows: crate `windows` (0.58), llamadas nativas a registro, IP Helper,
  `GetVolumeInformationW`, SMBIOS (`GetSystemFirmwareTable`), `SetComputerNameExW`, etc.
- CLI: `clap` (4). Notificaciones: `tauri-winrt-notification` (0.4) con respaldo en
  `MessageBoxW`.
- Icono y manifiesto se incrustan en el `.exe` con `winresource` (ver `build.rs`,
  `app.ico`, `app.manifest`).

## Compilación

No se usó un IDE: se compiló por línea de comandos con **Cargo**.

Requisitos recomendados en otra máquina Windows x64:

1. Rust estable instalado con `rustup` (el proyecto se compiló con Rust 1.100.1).
2. Microsoft C++ Build Tools (target `x86_64-pc-windows-msvc`), o bien MinGW-w64
   para el target `x86_64-pc-windows-gnu`.

Comandos:

```powershell
cargo test --all-targets
cargo build --release
```

El resultado queda en `target\release\GATMBYPASSID.exe`.

En el entorno donde se compiló este ZIP se usó el target GNU y MinGW en
`C:\mingw64\bin`:

```powershell
$env:Path = "C:\mingw64\bin;" + $env:Path
cargo test --all-targets
cargo build --release
```

`build.rs` añade automáticamente `windres.exe`/`ar.exe` de `C:\mingw64\bin` si no
están en el `PATH`. El flujo de CI de ejemplo está en
`.github/workflows/build.yml` y compila con MSVC en `windows-latest`.

## Estructura del menú de la bandeja

La captura está en `capturas/menu-bandeja.png` y corresponde al clic derecho real
del icono de la bandeja:

1. Nueva identidad
2. Ver estado
3. Deshacer último cambio
4. Abrir historial (snapshots)
5. Abrir cápsula de navegador
6. ——— separador ———
7. Salir

El doble clic en el icono (botón izquierdo) ejecuta «Nueva identidad». El menú se
construye en `src/tray.rs` con `Menu`, `MenuItem::with_id` y
`PredefinedMenuItem::separator`.

## Uso rápido

- Doble clic en `GATMBYPASSID.exe`: pide UAC, arranca en la bandeja y rota la
  identidad automáticamente.
- `GATMBYPASSID.exe --tray`: bandeja de diagnóstico, sin elevarse ni modificar nada.
- `GATMBYPASSID.exe --json Status`
- `GATMBYPASSID.exe --dry-run --json Apply --layers net,sys,hw,capsule`
- `GATMBYPASSID.exe --json Harness`
- `GATMBYPASSID.exe --selftest`

El ejecutable es autónomo: el icono, el manifiesto y los recursos ya están
incrustados; para funcionar solo necesita un Windows 10/11 x64 con sus DLL de
sistema. Para cambiar el serial de volumen (C:) se requiere opcionalmente
`volumeid.exe` de Sysinternals en el `PATH`; sin él, ese cambio queda solo
registrado como plan. Los detalles y límites están en `LIMITES.md` y `SIGUE`.

## Contenido del ZIP

- `src/`: código fuente completo en Rust (`main.rs`, `tray.rs`, `vault.rs`,
  `core/`, `layers/`, `hooks/`).
- `tests/`: prueba de integración del harness.
- `Cargo.toml`, `Cargo.lock`, `build.rs`, `app.ico`, `app.manifest`.
- `driver/`: plan/driver de ejemplo no aplicado automáticamente.
- `capturas/menu-bandeja.png`: captura del menú de bandeja.
- `.github/workflows/build.yml`: compilación CI con MSVC.
- `LIMITES.md`, `SIGUE`, `.gitignore`.
