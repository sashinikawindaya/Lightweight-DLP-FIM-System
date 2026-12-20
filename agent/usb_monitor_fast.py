import pythoncom
import win32com.client
from alert_sender import send_alert
from client_register import ensure_registered

def allowed_usb_list():
    return ['4828761315353704977']

def monitor_usb_events(client_id):
    print("[*] Fast USB monitoring started... Press Ctrl+C to stop.\n")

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
                print(f"   Serial      : {getattr(drive, 'SerialNumber', 'N/A')}")
                print(f"   Size (MB)   : {int(drive.Size) // (1024 * 1024)}\n")

                model = drive.Model
                deviceID = drive.DeviceID
                interface = drive.InterfaceType
                serial = getattr(drive, 'SerialNumber', 'N/A')
                size = int(drive.Size) // (1024 * 1024)

                details = {'model': model, 'deviceId': deviceID, 'interface': interface, 'serial': serial, 'size': size}
                if serial in allowed_usb_list():
                    print("USB is in allowed list\n")
                    send_alert(client_id=client_id, alert_type="USB", file_path="", severity="low", details=details)
                else:
                    print("USB Not allowed\n")
                    send_alert(client_id=client_id, alert_type="USB", file_path="", severity="high", details=details)

        except KeyboardInterrupt:
            print("\n[*] Stopped monitoring.")
            break
        except Exception as e:
            print(f"[!] Error: {e}")

if __name__ == "__main__":
    pythoncom.CoInitialize()
    client_id, _ = ensure_registered(verbose=True)
    monitor_usb_events(client_id)
