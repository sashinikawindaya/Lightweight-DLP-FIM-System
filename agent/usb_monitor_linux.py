import pyudev
import time

# For Windows, use win32con and win32gui instead of pyudev

def usb_detection():
    """
    Detects USB device connections and disconnections.
    """
    context = pyudev.Context()

    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by(subsystem='usb')
    monitor.start()

    print("Monitoring USB devices...")

    for device in iter(monitor.read_device, None):
        if device.action == 'add':
            print(f"USB device added: {device.sys_name}")
            # You can add further logic here, such as getting device properties
        elif device.action == 'remove':
            print(f"USB device removed: {device.sys_name}")
            # Handle removal logic here

if __name__ == "__main__":
    usb_detection()