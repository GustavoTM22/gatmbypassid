// GBI hooks DLL (E8): detours sobre
// RegQueryValueEx, GetAdaptersAddresses, GetComputerNameEx,
// NtQueryVolumeInformationFile y providers WMI
// Win32_ComputerSystemProduct, Win32_BaseBoard, Win32_BIOS,
// Win32_DiskDrive, Win32_Processor.
// Inyección por AppInit_DLLs (LoadAppInit_DLLs=1) con exclusión de
// csrss, services, lsass, dwm, winlogon, smss y el propio exe.
// Lee el perfil de HKLM\SOFTWARE\GBI-Engine\Active; sin perfil,
// passthrough exacto.

#include <windows.h>

// Target functions (stubs; real detours requieren MinHook)
HRESULT RegQueryValueEx_Hook(...)
NTSTATUS GetAdaptersAddresses_Hook(...)
DWORD GetComputerNameEx_Hook(...)
NTSTATUS NtQueryVolumeInformationFile_Hook(...)
HRESULT Win32_ComputerSystemProduct_Hook(...)
HRESULT Win32_BaseBoard_Hook(...)
HRESULT Win32_BIOS_Hook(...)
HRESULT Win32_DiskDrive_Hook(...)
HRESULT Win32_Processor_Hook(...)
