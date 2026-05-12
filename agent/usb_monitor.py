"""
usb_monitor.py — USB Device Monitor for the SMB DLP agent (Windows).

Uses win32com.client with WQL __InstanceCreationEvent query —
the reliable approach confirmed working in usb_monitor_fast.py.

Flow on USB insertion:
  1. WQL watcher fires on Win32_DiskDrive creation (within 2s poll)
  2. Extract serial number from drive object
  3. Check against allowlist from local policy.json
  4. ALLOWED     → send info alert
  5. UNAUTHORIZED → disable USBSTOR via registry (Start=4)
                  → attempt device eject via DeviceIoControl
                  → send high alert

Requires (Windows only): pywin32
  pip install pywin32 wmi
  python Scripts/pywin32_postinstall.py -install
"""

import os
import threading
import time

from logger import get_logger
from alert_sender import send_alert
from policy_sync import get_current_policy

log = get_logger(__name__)

_USBSTOR_REG_KEY   = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
_REG_START_ENABLE  = 3
_REG_START_DISABLE = 4


# ── USBSTOR registry ──────────────────────────────────────────────────────────

def _set_usbstor(start_value: int) -> bool:
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, _USBSTOR_REG_KEY, 0, winreg.KEY_SET_VALUE
        )
        winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, start_value)
        winreg.CloseKey(key)
        state = "DISABLED" if start_value == _REG_START_DISABLE else "ENABLED"
        log.info(f"USBSTOR {state} (Start={start_value})")
        return True
    except PermissionError:
        log.error("Cannot modify USBSTOR registry — run agent as Administrator.")
        return False
    except Exception as e:
        log.error(f"USBSTOR registry error: {e}")
        return False


# ── Eject ─────────────────────────────────────────────────────────────────────

def _eject_drive(device_id: str):
    try:
        import win32file, win32con
        IOCTL_STORAGE_EJECT_MEDIA = 0x2D4808
        handle = win32file.CreateFile(
            device_id,
            win32con.GENERIC_READ | win32con.GENERIC_WRITE,
            win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
            None, win32con.OPEN_EXISTING, 0, None,
        )
        win32file.DeviceIoControl(handle, IOCTL_STORAGE_EJECT_MEDIA, None, 0)
        handle.Close()
        log.info(f"Device ejected: {device_id}")
    except Exception as e:
        log.warning(f"Eject failed for {device_id}: {e}")


# ── Policy helpers ────────────────────────────────────────────────────────────

def _is_allowed(serial: str) -> bool:
    pol       = get_current_policy()
    allowlist = pol.get("usb", {}).get("allowed_serials", [])
    serial_clean = serial.strip().lower()
    return any(s.strip().lower() == serial_clean for s in allowlist)


def _should_block() -> bool:
    return get_current_policy().get("usb", {}).get("block_unauthorized", True)


# ══════════════════════════════════════════════════════════════════════════════
# USB MONITOR
# ══════════════════════════════════════════════════════════════════════════════

class USBMonitor:

    def __init__(self):
        self._stop_event      = threading.Event()
        self._thread          = threading.Thread(
            target=self._run, name="usb-monitor", daemon=True
        )
        self._blocked_serials: set = set()

    def start(self):
        log.info("USBMonitor starting.")
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        self._thread.join(timeout=5)
        if self._blocked_serials:
            _set_usbstor(_REG_START_ENABLE)
        log.info("USBMonitor stopped.")

    def _run(self):
        try:
            import pythoncom
            import win32com.client
        except ImportError:
            log.error(
                "pywin32 not installed — USB monitor cannot start. "
                "Run: pip install pywin32 wmi && "
                "python Scripts/pywin32_postinstall.py -install"
            )
            return

        pythoncom.CoInitialize()
        try:
            self._watch(win32com)
        except Exception as e:
            log.error(f"USB monitor fatal error: {e}")
        finally:
            pythoncom.CoUninitialize()

    def _watch(self, win32com):
        """
        WQL event watcher — same method as the confirmed-working usb_monitor_fast.py.
        WITHIN 2 = WMI polls for new disk drives every 2 seconds.
        NextEvent(500) = 500ms timeout so stop_event is checked regularly.
        """
        wmi_svc = win32com.client.GetObject("winmgmts:")

        insert_watcher = wmi_svc.ExecNotificationQuery(
            "SELECT * FROM __InstanceCreationEvent WITHIN 2 "
            "WHERE TargetInstance ISA 'Win32_DiskDrive'"
        )
        remove_watcher = wmi_svc.ExecNotificationQuery(
            "SELECT * FROM __InstanceDeletionEvent WITHIN 2 "
            "WHERE TargetInstance ISA 'Win32_DiskDrive'"
        )

        log.info("USB WQL watcher active — listening for device events.")

        while not self._stop_event.is_set():
            # Check insertions
            try:
                event = insert_watcher.NextEvent(500)
                drive = event.TargetInstance
                if drive.InterfaceType == "USB":
                    self._on_insert(drive)
            except Exception as e:
                msg = str(e)
                # 0x80043001 = timed out (normal, not an error)
                if "0x80043001" not in msg:
                    log.debug(f"Insert watcher tick: {e}")

            # Check removals
            try:
                event = remove_watcher.NextEvent(500)
                drive = event.TargetInstance
                if drive.InterfaceType == "USB":
                    self._on_remove(drive)
            except Exception as e:
                if "0x80043001" not in str(e):
                    log.debug(f"Remove watcher tick: {e}")

    def _on_insert(self, drive):
        serial  = (getattr(drive, "SerialNumber", "") or "").strip()
        model   = getattr(drive, "Model", "Unknown")
        dev_id  = getattr(drive, "DeviceID", "")
        size_mb = 0
        try:
            size_mb = int(drive.Size) // (1024 * 1024)
        except Exception:
            pass

        log.info(f"USB inserted | Model: {model} | Serial: {serial} | {size_mb} MB")

        details = {
            "model":    model,
            "serial":   serial,
            "deviceId": dev_id,
            "size_mb":  size_mb,
        }

        if _is_allowed(serial):
            log.info(f"USB ALLOWED: {serial}")
            details["action"] = "allowed"
            send_alert(alert_type="USB", severity="info", details=details)
        else:
            log.warning(f"USB UNAUTHORIZED: {serial}")
            details["action"] = "blocked" if _should_block() else "detected"

            if _should_block():
                _set_usbstor(_REG_START_DISABLE)
                self._blocked_serials.add(serial)
                time.sleep(1)
                if dev_id:
                    _eject_drive(dev_id)

            send_alert(alert_type="USB", severity="high", details=details)

    def _on_remove(self, drive):
        serial = (getattr(drive, "SerialNumber", "") or "").strip()
        model  = getattr(drive, "Model", "Unknown")
        log.info(f"USB removed | Model: {model} | Serial: {serial}")

        if serial in self._blocked_serials:
            self._blocked_serials.discard(serial)
            if not self._blocked_serials:
                _set_usbstor(_REG_START_ENABLE)
                log.info("USBSTOR re-enabled.")

        send_alert(
            alert_type="USB", severity="info",
            details={"serial": serial, "model": model, "action": "removed"},
        )


if __name__ == "__main__":
    monitor = USBMonitor()
    monitor.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        monitor.stop()