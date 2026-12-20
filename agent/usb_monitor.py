import wmi
import pythoncom
import threading

def monitor_usb():
    # Ensure COM is initialized in this thread
    pythoncom.CoInitialize()

    c = wmi.WMI()
    watcher_insert = c.Win32_USBControllerDevice.watch_for("creation")
    watcher_remove = c.Win32_USBControllerDevice.watch_for("deletion")

    print("[*] Monitoring USB mass storage devices...\n")

    while True:
        try:
            inserted = watcher_insert(timeout_ms=500)
            if inserted:
                print("[+] USB device connected.")
                log_usb_devices()

        except wmi.x_wmi_timed_out:
            pass

        try:
            removed = watcher_remove(timeout_ms=500)
            if removed:
                print("[-] USB device disconnected.")
                log_usb_devices()

        except wmi.x_wmi_timed_out:
            pass

def log_usb_devices():
    c = wmi.WMI()
    for disk in c.Win32_DiskDrive():
        if "USB" in disk.InterfaceType:
            print(f"  DeviceID     : {disk.DeviceID}")
            print(f"  Caption      : {disk.Caption}")
            print(f"  Model        : {disk.Model}")
            print(f"  SerialNumber : {disk.SerialNumber if hasattr(disk, 'SerialNumber') else 'N/A'}")
            print(f"  Size         : {int(disk.Size) // (1024*1024)} MB\n")

if __name__ == "__main__":
    # Run monitoring in a separate thread to avoid blocking
    t = threading.Thread(target=monitor_usb, daemon=True)
    t.start()

    try:
        # Sleep until the monitor thread ends. join() with a timeout (not a bare
        # `while True: pass`) uses no CPU and still lets Ctrl+C through on Windows.
        while t.is_alive():
            t.join(timeout=1)
    except KeyboardInterrupt:
        print("\n[*] Stopped USB monitoring.")
