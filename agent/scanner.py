"""
scanner.py — PII/Secrets file content scanner for the SMB DLP agent.

Scans files under configured paths using regex rules from policy.json.
Supports: .txt, .csv, .log, .json, .xml, .html, .py, .js, .docx, .pdf, .xlsx

Two trigger modes:
  1. Scheduled — runs every scan_interval_seconds (default 3600s / 1 hour)
  2. On-demand  — triggered by agent.py when rescan_pending flag fires

Post-validators:
  - luhn   — credit card number Luhn check
  - iban   — IBAN mod-97 check

Usage (run as a thread in agent.py):
    from scanner import Scanner
    scanner = Scanner()
    scanner.start()        # starts background scheduled scan thread
    scanner.scan_now()     # trigger an immediate on-demand scan
    scanner.stop()
"""

import os
import re
import threading
import time
from pathlib import Path

from logger import get_logger
from alert_sender import send_alert
from policy_sync import get_current_policy

log = get_logger(__name__)

DEFAULT_INTERVAL = 3600   # 1 hour

# ── Supported file extensions ─────────────────────────────────────────────────
TEXT_EXTENSIONS = {
    ".txt", ".csv", ".log", ".json", ".xml", ".html", ".htm",
    ".py", ".js", ".ts", ".md", ".yaml", ".yml", ".ini", ".cfg",
    ".conf", ".sh", ".bat", ".ps1", ".sql", ".env",
}
DOCX_EXTENSIONS  = {".docx"}
PDF_EXTENSIONS   = {".pdf"}
XLSX_EXTENSIONS  = {".xlsx", ".xls"}


# ══════════════════════════════════════════════════════════════════════════════
# POST-VALIDATORS
# ══════════════════════════════════════════════════════════════════════════════

def _luhn_check(number: str) -> bool:
    """Validate a credit card number with the Luhn algorithm."""
    digits = re.sub(r"\D", "", number)
    if len(digits) < 13:
        return False
    total = 0
    reverse = digits[::-1]
    for i, d in enumerate(reverse):
        n = int(d)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _iban_check(iban: str) -> bool:
    """Validate an IBAN with mod-97."""
    cleaned = re.sub(r"\s", "", iban).upper()
    if len(cleaned) < 15:
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = ""
    for ch in rearranged:
        numeric += str(ord(ch) - 55) if ch.isalpha() else ch
    try:
        return int(numeric) % 97 == 1
    except ValueError:
        return False


_POST_VALIDATORS = {
    "luhn": _luhn_check,
    "iban": _iban_check,
}


# ══════════════════════════════════════════════════════════════════════════════
# TEXT EXTRACTION
# ══════════════════════════════════════════════════════════════════════════════

def _extract_text(file_path: str) -> str | None:
    """
    Extract plain text from a file based on its extension.
    Returns None if the file cannot be read or is unsupported.
    """
    ext = Path(file_path).suffix.lower()

    if ext in TEXT_EXTENSIONS:
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except Exception:
            return None

    if ext in DOCX_EXTENSIONS:
        try:
            from docx import Document
            doc = Document(file_path)
            return "\n".join(p.text for p in doc.paragraphs)
        except Exception as e:
            log.debug(f"DOCX read error {file_path}: {e}")
            return None

    if ext in PDF_EXTENSIONS:
        try:
            import pdfplumber
            text_parts = []
            with pdfplumber.open(file_path) as pdf:
                for page in pdf.pages:
                    t = page.extract_text()
                    if t:
                        text_parts.append(t)
            return "\n".join(text_parts)
        except Exception as e:
            log.debug(f"PDF read error {file_path}: {e}")
            return None

    if ext in XLSX_EXTENSIONS:
        try:
            import openpyxl
            wb = openpyxl.load_workbook(file_path, read_only=True, data_only=True)
            parts = []
            for ws in wb.worksheets:
                for row in ws.iter_rows(values_only=True):
                    parts.append(" ".join(str(c) for c in row if c is not None))
            return "\n".join(parts)
        except Exception as e:
            log.debug(f"XLSX read error {file_path}: {e}")
            return None

    return None   # unsupported extension


# ══════════════════════════════════════════════════════════════════════════════
# SCANNING LOGIC
# ══════════════════════════════════════════════════════════════════════════════

def _compile_rules(rules: list[dict]) -> list[dict]:
    """
    Pre-compile regex patterns from policy scan_rules list.
    Returns rules with an added 'compiled' key.
    """
    compiled = []
    for rule in rules:
        pattern = rule.get("pattern") or rule.get("regex", "")
        flags_str = rule.get("flags", "")
        flags = 0
        if "i" in flags_str:
            flags |= re.IGNORECASE
        if "m" in flags_str:
            flags |= re.MULTILINE
        try:
            compiled.append({**rule, "compiled": re.compile(pattern, flags)})
        except re.error as e:
            log.warning(f"Invalid regex in rule '{rule.get('name', '?')}': {e}")
    return compiled


def _scan_text(text: str, rules: list[dict]) -> list[dict]:
    """
    Apply all compiled rules to text content.
    Returns list of finding dicts.
    """
    findings = []
    for rule in rules:
        regex     = rule.get("compiled")
        validator = rule.get("post_validate")

        if not regex:
            continue

        for match in regex.finditer(text):
            value = match.group(0)

            # Post-validate if required
            if validator and validator in _POST_VALIDATORS:
                if not _POST_VALIDATORS[validator](value):
                    continue

            # Redact value in the finding — don't log raw PII
            redacted = value[:4] + "****" + value[-2:] if len(value) > 8 else "****"

            findings.append({
                "rule":     rule.get("name", rule.get("description", "unknown")),
                "category": rule.get("category", ""),
                "severity": rule.get("severity", "medium"),
                "match":    redacted,
                "offset":   match.start(),
            })

    return findings


def _scan_file(file_path: str, rules: list[dict]) -> list[dict]:
    """Scan a single file. Returns list of findings."""
    text = _extract_text(file_path)
    if text is None:
        return []
    return _scan_text(text, rules)


def _get_scan_paths() -> list[str]:
    pol = get_current_policy()
    return pol.get("scan_paths", [])


def _get_rules() -> list[dict]:
    pol = get_current_policy()
    raw_rules = pol.get("scan_rules", [])

    # Support both list format and the original dict format from policy.json
    if isinstance(raw_rules, dict):
        converted = []
        for name, rule in raw_rules.items():
            converted.append({
                "name":          name,
                "pattern":       rule.get("regex", ""),
                "flags":         rule.get("flags", ""),
                "category":      rule.get("category", ""),
                "severity":      rule.get("severity", "medium"),
                "post_validate": rule.get("post_validate"),
                "description":   rule.get("description", ""),
            })
        return converted
    return raw_rules


def run_scan() -> int:
    """
    Run a full scan of all configured scan_paths.
    Returns total number of findings across all files.
    """
    scan_paths = _get_scan_paths()
    if not scan_paths:
        log.warning("Scanner: no scan_paths configured in policy.")
        return 0

    raw_rules = _get_rules()
    if not raw_rules:
        log.warning("Scanner: no scan_rules configured in policy.")
        return 0

    rules     = _compile_rules(raw_rules)
    total     = 0
    scanned   = 0
    all_exts  = TEXT_EXTENSIONS | DOCX_EXTENSIONS | PDF_EXTENSIONS | XLSX_EXTENSIONS

    log.info(f"Scanner: starting scan of {len(scan_paths)} path(s) with {len(rules)} rule(s).")

    for base_path in scan_paths:
        if not os.path.exists(base_path):
            log.warning(f"Scanner: path not found, skipping: {base_path}")
            continue

        files = []
        if os.path.isfile(base_path):
            files = [base_path]
        else:
            for root, _, fnames in os.walk(base_path):
                for fname in fnames:
                    if Path(fname).suffix.lower() in all_exts:
                        files.append(os.path.join(root, fname))

        for file_path in files:
            scanned += 1
            findings = _scan_file(file_path, rules)

            if findings:
                # Group findings by severity — send highest-severity alert
                severities = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
                top = max(findings, key=lambda f: severities.get(f["severity"], 0))

                log.warning(
                    f"Scanner: {len(findings)} finding(s) in {file_path} "
                    f"(top: {top['rule']} / {top['severity']})"
                )

                send_alert(
                    alert_type="SCAN",
                    severity=top["severity"],
                    file_path=file_path,
                    details={
                        "findings_count": len(findings),
                        "findings":       findings[:10],   # cap at 10 per file
                        "rules_matched":  list({f["rule"] for f in findings}),
                    },
                )
                total += len(findings)

    log.info(f"Scanner: complete. {scanned} files scanned, {total} finding(s).")
    return total


# ══════════════════════════════════════════════════════════════════════════════
# SCANNER CLASS
# ══════════════════════════════════════════════════════════════════════════════

class Scanner:
    """
    Background thread that runs scheduled and on-demand scans.
    """

    def __init__(self):
        self._stop_event  = threading.Event()
        self._scan_event  = threading.Event()
        self._thread      = threading.Thread(
            target=self._run, name="scanner", daemon=True
        )

    def start(self):
        log.info("Scanner started.")
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        self._scan_event.set()   # unblock any waiting
        self._thread.join(timeout=5)
        log.info("Scanner stopped.")

    def scan_now(self):
        """Trigger an immediate on-demand scan (called on rescan_pending)."""
        log.info("Scanner: on-demand scan triggered.")
        self._scan_event.set()

    def _run(self):
        # Run first scan shortly after startup (30s delay to let policy sync)
        self._stop_event.wait(timeout=30)
        if not self._stop_event.is_set():
            run_scan()

        while not self._stop_event.is_set():
            pol      = get_current_policy()
            interval = int(pol.get("scan_interval_seconds", DEFAULT_INTERVAL))

            # Wait for scheduled interval OR on-demand trigger
            triggered = self._scan_event.wait(timeout=interval)
            self._scan_event.clear()

            if not self._stop_event.is_set():
                run_scan()


if __name__ == "__main__":
    # Quick test — scan current directory with a simple email rule
    import json, os

    os.makedirs("config", exist_ok=True)
    with open("config/policy.json", "w") as f:
        json.dump({
            "scan_paths": ["."],
            "scan_rules": [{
                "name": "Email",
                "pattern": r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
                "flags": "i",
                "category": "PII",
                "severity": "medium",
            }],
        }, f)

    findings = run_scan()
    print(f"Total findings: {findings}")