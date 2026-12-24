#include <ntddk.h>
#include <ntstatus.h>

// Synthetic SMBIOS table (with valid checksums).
static BYTE smbios_table[17] = {0x80, 0x02, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNLOAD_DISPOSITION Unload) {
    // Register the device interface
    // ...
    return STATUS_SUCCESS;
}

VOID EvtDeviceArrival(PDEVICE_OBJECT DeviceObject, PUNLOAD_DISPOSITION Unload, PIRP Irp, DWORD Flags) {
    // ...
}

NTSTATUS DispatchRoutine(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    // handle IRP_MJ_DEVICE_CONTROL / IRP_MJ_SYSTEM
    Irp->IoStatus.Status = STATUS_SUCCESS;
    return TRUE;
}

NTSTATUS SysDeviceIoControl(PDRIVER_OBJECT DeviceObject, PIRP Irp) {
    // handle IOCTL_STORAGE_QUERY_PROPERTY and SetSystemFirmwareTable
    Irp->IoStatus.Status = STATUS_SUCCESS;
    return TRUE;
}

NTSTATUS SetSystemFirmwareTable(PDWORD Size, PVOID Buffer) {
    // copy synthetic SMBIOS
    return STATUS_SUCCESS;
}
