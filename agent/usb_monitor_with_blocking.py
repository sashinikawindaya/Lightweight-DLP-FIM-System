import pythoncom
import win32com.client
import win32file
import win32api
import time
from alert_sender import send_alert
from client_register import ensure_registered

# Your allowed list
def allowed_usb_list():
    return ['4828761315353704977']  # Add your approved serials here

# Safely eject USB drive
def eject_drive(drive_letter):
    try:
        handle = win32file.CreateFile(
            f"\\\\.\\{drive_letter[0]}:",
            win32file.GENERIC_READ,
            win32file.FILE_SHARE_READ | win32file.FILE_SHARE_WRITE,
            None,
            win32file.OPEN_EXISTING,
            0,
            None
        )
        win32file.DeviceIoControl(
            handle,
            0x2D4808,  # IOCTL_STORAGE_EJECT_MEDIA
            None,
            0
        )
        print(f"[OK] Ejected USB drive {drive_letter}")
        return True
    except Exception as e:
        print(f"[!] Eject failed for {drive_letter}: {e}")
        return False

# Map physical drive (with DeviceID) to mounted volumes (e.g., E:\)
def get_volumes_for_device(device_id):
    wmi = win32com.client.GetObject("winmgmts:")
    device_id = device_id.replace('\\', '\\\\')  # escape backslashes
    partitions = wmi.ExecQuery(
        f"ASSOCIATORS OF {{Win32_DiskDrive.DeviceID='{device_id}'}} "
        "WHERE AssocClass = Win32_DiskDriveToDiskPartition"
    )

    drive_letters = []
    for partition in partitions:
        logical_disks = wmi.ExecQuery(
            f"ASSOCIATORS OF {{Win32_DiskPartition.DeviceID='{partition.DeviceID}'}} "
            "WHERE AssocClass = Win32_LogicalDiskToPartition"
        )
        for disk in logical_disks:
            drive_letters.append(disk.DeviceID + '\\')
    return drive_letters

# Main USB monitor loop
def monitor_usb_events(client_id):
    print("[*] USB monitoring started... Press Ctrl+C to stop.\n")

    wmi = win32com.client.GetObject("winmgmts:")
    query = (
        "SELECT * FROM __InstanceCreationEvent WITHIN 2 "
        "WHERE TargetInstance ISA 'Win32_DiskDrive'"
    )
    watcher = wmi.ExecNotificationQuery(query)

    while True:
        try:
            event = watcher.NextEvent()
            drive = event.TargetInstance

            if drive.InterfaceType == "USB":
                print("[+] USB device connected:")
                print(f"   Model       : {drive.Model}")
                print(f"   DeviceID    : {drive.DeviceID}")
                print(f"   Interface   : {drive.InterfaceType}")
                serial = getattr(drive, 'SerialNumber', 'N/A')
                print(f"   Serial      : {serial}")
                print(f"   Size (MB)   : {int(drive.Size) // (1024 * 1024)}\n")

                details = {
                    "model": drive.Model,
                    "deviceId": drive.DeviceID,
                    "interface": drive.InterfaceType,
                    "serial": serial,
                    "size": int(drive.Size) // (1024 * 1024),
                }

                if serial in allowed_usb_list():
                    print("[OK] USB is allowed.\n")
                    details["action"] = "allowed"
                    send_alert(client_id, "USB", "", "low", details)
                else:
                    print("[X] USB not allowed. Attempting to block...\n")
                    # wait for drive letter to be mounted
                    time.sleep(3)
                    volumes = get_volumes_for_device(drive.DeviceID)
                    ejected = [vol for vol in volumes if eject_drive(vol)]
                    if not volumes:
                        print("[!] Could not find mounted volumes for this USB device.\n")

                    # "blocked" only if every volume was ejected; otherwise the drive may still be usable.
                    blocked = bool(volumes) and len(ejected) == len(volumes)
                    details["action"] = "blocked" if blocked else "block_failed"
                    details["volumes"] = volumes
                    details["ejected"] = ejected
                    send_alert(client_id, "USB", "", "high" if blocked else "critical", details)

        except KeyboardInterrupt:
            print("\n[*] Stopped monitoring.")
            break
        except Exception as e:
            print(f"[!] Error: {e}")

if __name__ == "__main__":
    pythoncom.CoInitialize()
    client_id, _ = ensure_registered(verbose=True)
    monitor_usb_events(client_id)
