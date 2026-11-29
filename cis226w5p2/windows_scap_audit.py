#!/usr/bin/env python3
"""Windows SCAP audit orchestrator.

Uses DISA SCAP Compliance Checker (SCC) for SCAP content. Adds a separate,
read-only Windows posture snapshot. It does not remediate or claim that one
benchmark proves compliance with every framework.

Run from an elevated PowerShell prompt:
  py windows_scap_audit.py --scc "C:\\Program Files\\SCAP Compliance Checker\\cscc.exe"
  py windows_scap_audit.py --configure --scc "C:\\Program Files\\SCAP Compliance Checker\\cscc.exe"
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import datetime as dt
import html
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import time
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT = 4 * 60 * 60
REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

# Fixed PowerShell source; no user-provided text is interpolated into it.
POWERSHELL_SNAPSHOT = r'''
$ErrorActionPreference = 'Continue'
$result = [ordered]@{}
$result.CollectedUtc = (Get-Date).ToUniversalTime().ToString('o')
$result.ComputerName = $env:COMPUTERNAME
$result.OS = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture
try { $d = Get-MpComputerStatus; $sig = $null; if ($d.AntivirusSignatureLastUpdated) { $sig = $d.AntivirusSignatureLastUpdated.ToString('o') }; $result.Defender = [ordered]@{ Available=$true; AntivirusEnabled=$d.AntivirusEnabled; RealTimeProtectionEnabled=$d.RealTimeProtectionEnabled; AntivirusSignatureLastUpdated=$sig; TamperProtectionEnabled=$d.IsTamperProtected } } catch { $result.Defender = @{ Available=$false; Error=$_.Exception.Message } }
try { $result.Firewall = @(Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction) } catch { $result.Firewall = @{ Available=$false; Error=$_.Exception.Message } }
try { $result.BitLocker = @(Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod) } catch { $result.BitLocker = @{ Available=$false; Error=$_.Exception.Message } }
try { $result.SecureBoot = Confirm-SecureBootUEFI } catch { $result.SecureBoot = $null; $result.SecureBootNote = $_.Exception.Message }
try { $result.SMB1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { $result.SMB1 = $null; $result.SMB1Note = $_.Exception.Message }
try { $result.UAC = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction Stop).EnableLUA } catch { $result.UAC = $null }
try { $result.RDPEnabled = ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop).fDenyTSConnections -eq 0) } catch { $result.RDPEnabled = $null }
try { $result.PendingReboot = [bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')) } catch { $result.PendingReboot = $null }
$result | ConvertTo-Json -Depth 6 -Compress
'''


class AuditError(Exception):
    pass


def is_windows() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def discover_scc(explicit: str | None = None) -> Path:
    candidates: list[Path] = []
    if explicit:
        p = Path(explicit).expanduser()
        if p.is_dir():
            candidates.extend([p / "cscc.exe", p / "SCC.exe"])
        else:
            candidates.append(p)
    else:
        for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
            root = os.environ.get(env_name)
            if root:
                candidates.extend([
                    Path(root) / "SCAP Compliance Checker" / "cscc.exe",
                    Path(root) / "SCAP Compliance Checker" / "SCC.exe",
                    Path(root) / "DISA" / "SCC" / "cscc.exe",
                ])
        found = shutil.which("cscc.exe")
        if found:
            candidates.append(Path(found))
    for candidate in candidates:
        try:
            if _is_reparse_point(candidate):
                continue
            resolved = candidate.resolve(strict=True)
            if resolved.is_file() and not _is_reparse_point(resolved):
                return resolved
        except (OSError, RuntimeError):
            continue
    raise AuditError("Could not locate SCC's cscc.exe. Install the official Windows SCC package and pass --scc with its full path.")


def _is_reparse_point(path: Path) -> bool:
    try:
        attrs = getattr(path.lstat(), "st_file_attributes", 0)
        return bool(attrs & REPARSE_POINT) or path.is_symlink()
    except OSError:
        return False


def secure_output_dir(path: Path) -> Path:
    if not is_windows():
        raise AuditError("This Windows audit runner must be executed on Windows.")
    path = path.expanduser().absolute()
    if path.exists() and _is_reparse_point(path):
        raise AuditError("Output directory cannot be a symlink or reparse point.")
    path.mkdir(parents=True, exist_ok=True)
    resolved = path.resolve(strict=True)
    if not resolved.is_dir() or _is_reparse_point(resolved):
        raise AuditError("Output path must be a normal directory, not a reparse point.")
    # Disable inherited ACLs; grant full control only to current user and SYSTEM.
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    whoami = system_root / "System32" / "whoami.exe"
    icacls = system_root / "System32" / "icacls.exe"
    if not whoami.is_file() or not icacls.is_file():
        raise AuditError("Required Windows security utilities whoami.exe/icacls.exe were not found in System32.")
    who = subprocess.run([str(whoami), "/user", "/fo", "csv", "/nh"],
                         capture_output=True, text=True, timeout=15, check=False)
    if who.returncode != 0:
        raise AuditError("Unable to determine current Windows account SID for output ACL.")
    import csv
    import io
    rows = list(csv.reader(io.StringIO(who.stdout)))
    if not rows or len(rows[0]) < 2 or not rows[0][1].startswith("S-"):
        raise AuditError("Could not safely parse current user SID; refusing to create report directory.")
    user_sid = rows[0][1]
    acl = subprocess.run(
        [str(icacls), str(resolved), "/inheritance:r", "/grant:r",
         f"*{user_sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
        capture_output=True, text=True, timeout=30, check=False)
    if acl.returncode != 0:
        raise AuditError(f"Could not lock down report directory ACL: {(acl.stderr or acl.stdout)[-1000:]}")
    return resolved


def private_file(directory: Path, stem: str, suffix: str) -> Path:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for i in range(100):
        candidate = directory / f"{stem}_{stamp}_{os.getpid()}_{i}{suffix}"
        try:
            fd = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            return candidate
        except FileExistsError:
            continue
    raise AuditError("Could not allocate a unique report filename.")


def run_process(command: list[str], *, timeout: int, cwd: Path | None = None,
                env: dict[str, str] | None = None, interactive: bool = False) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(command, stdin=None if interactive else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, cwd=str(cwd) if cwd else None,
                              env=env or os.environ.copy(), shell=False, check=False,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired as exc:
        raise AuditError(f"Process timed out after {timeout} seconds: {Path(command[0]).name}") from exc
    except OSError as exc:
        raise AuditError(f"Could not launch {Path(command[0]).name}: {exc}") from exc


def collect_windows_snapshot(timeout: int = 90) -> dict[str, Any]:
    if not is_windows():
        raise AuditError("Windows posture collection is only available on Windows.")
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    windows_powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    pwsh7 = program_files / "PowerShell" / "7" / "pwsh.exe"
    ps_path = windows_powershell if windows_powershell.is_file() else pwsh7
    if not ps_path.is_file():
        raise AuditError("PowerShell was not found in its standard installation location.")
    ps = str(ps_path)
    encoded = base64.b64encode(POWERSHELL_SNAPSHOT.encode("utf-16le")).decode("ascii")
    proc = run_process([ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], timeout=timeout)
    if proc.returncode != 0:
        raise AuditError(f"PowerShell posture snapshot failed: {proc.stdout[-1500:]}")
    # PowerShell may emit warning lines; parse the final JSON object line.
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    for line in reversed(lines):
        try:
            value = json.loads(line)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            continue
    raise AuditError("PowerShell returned no parseable JSON posture snapshot.")



def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def inventory_scap_content(content_path: Path) -> list[dict[str, Any]]:
    """Read profile IDs/titles from SCAP XML or an archive without extracting it."""
    path = content_path.expanduser().resolve(strict=True)
    xml_payloads: list[tuple[str, bytes]] = []
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                if item.is_dir() or not item.filename.lower().endswith((".xml", ".scap")):
                    continue
                if item.file_size > 100 * 1024 * 1024:
                    continue
                # Never extract archive members; read only bounded XML payloads.
                payload = archive.read(item)
                if b"<" in payload[:4096]:
                    xml_payloads.append((item.filename, payload))
    elif path.is_file() and path.stat().st_size <= 100 * 1024 * 1024:
        xml_payloads.append((path.name, path.read_bytes()))
    else:
        raise AuditError("Content must be a readable SCAP XML file or ZIP no larger than 100 MB per XML member.")

    found: list[dict[str, Any]] = []
    for source_name, payload in xml_payloads:
        try:
            root = ET.fromstring(payload)
        except ET.ParseError:
            continue
        benchmark_title = ""
        for child in root:
            if _local_name(child.tag) == "title" and child.text:
                benchmark_title = child.text.strip()
                break
        benchmark_id = root.attrib.get("id", "")
        for node in root.iter():
            if _local_name(node.tag) != "Profile":
                continue
            titles = [e.text.strip() for e in node if _local_name(e.tag) == "title" and e.text]
            platforms = [e.attrib.get("idref", "") for e in node if _local_name(e.tag) == "platform"]
            text_blob = " ".join([benchmark_title, benchmark_id, node.attrib.get("id", ""), *titles, *platforms]).lower()
            windows_hint = any(token in text_blob for token in ("windows", "microsoft", "win10", "win11", "win_server"))
            found.append({
                "source": source_name,
                "benchmark_title": benchmark_title,
                "benchmark_id": benchmark_id,
                "profile_id": node.attrib.get("id", ""),
                "profile_title": titles[0] if titles else "(untitled profile)",
                "platform_refs": platforms,
                "windows_candidate": windows_hint,
            })
    return found

def build_html(summary: dict[str, Any]) -> str:
    def esc(value: Any) -> str:
        if isinstance(value, (dict, list)):
            value = json.dumps(value, indent=2, default=str)
        return html.escape(str(value))
    rows = "".join(f"<tr><th>{esc(k)}</th><td><pre>{esc(v)}</pre></td></tr>" for k, v in summary.items())
    return "<!doctype html><html><head><meta charset='utf-8'><title>Windows SCAP Audit</title>" \
           "<style>body{font:14px Segoe UI,Arial;margin:2rem}table{border-collapse:collapse;width:100%}" \
           "th,td{border:1px solid #bbb;padding:.6rem;text-align:left;vertical-align:top}pre{white-space:pre-wrap;margin:0}</style>" \
           f"</head><body><h1>Windows security assessment</h1><p>Read-only snapshot and SCC execution metadata. " \
           f"This report is not, by itself, a certification of framework compliance.</p><table>{rows}</table></body></html>"


def run_audit(scc_path: str, output_dir: Path, timeout: int = DEFAULT_TIMEOUT,
              configure: bool = False, require_admin: bool = True) -> int:
    if not is_windows():
        raise AuditError("Run this script on Windows; this environment-specific version does not run on Linux/macOS.")
    if require_admin and not is_admin():
        raise AuditError("Administrator privileges are required for a complete local assessment. Open PowerShell as Administrator.")
    if timeout < 60 or timeout > 24 * 60 * 60:
        raise AuditError("Timeout must be between 60 and 86400 seconds.")
    scc = discover_scc(scc_path)
    out = secure_output_dir(output_dir)
    mode = "configure" if configure else "scan"
    log = private_file(out, f"scc_{mode}", ".log")
    # SCC's documented CLI workflow uses --config for its interactive content/profile
    # configuration. A scan with no switches uses the saved SCC options.xml selection.
    command = [str(scc), "--config"] if configure else [str(scc)]
    print(f"[*] SCC executable: {scc}")
    print(f"[*] Mode: {mode}; timeout: {timeout}s")
    if not configure:
        print("[*] SCC will scan using the content and profiles already enabled in its own configuration.")
    start = time.monotonic()
    proc = run_process(command, timeout=timeout, cwd=scc.parent, interactive=configure)
    elapsed = round(time.monotonic() - start, 2)
    log.write_text(proc.stdout, encoding="utf-8")
    snapshot: dict[str, Any] = {}
    snapshot_error = None
    if not configure:
        try:
            snapshot = collect_windows_snapshot()
        except AuditError as exc:
            snapshot_error = str(exc)
    summary = {
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "host": platform.node(),
        "windows_version": platform.platform(),
        "scc_executable": str(scc),
        "scc_mode": mode,
        "scc_exit_code": proc.returncode,
        "scc_elapsed_seconds": elapsed,
        "scc_log": str(log),
        "framework_scope": "Determined by the benchmark/content and profile enabled in SCC. Verify mappings and coverage separately; no universal multi-framework claim is made.",
        "windows_posture_snapshot": snapshot,
        "posture_snapshot_error": snapshot_error,
    }
    json_path = private_file(out, "windows_audit", ".json")
    html_path = private_file(out, "windows_audit", ".html")
    json_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    html_path.write_text(build_html(summary), encoding="utf-8")
    print(f"[+] SCC log: {log}")
    print(f"[+] JSON summary: {json_path}")
    print(f"[+] HTML summary: {html_path}")
    if snapshot_error:
        print(f"[!] Windows posture snapshot incomplete: {snapshot_error}")
    if proc.returncode != 0:
        raise AuditError(f"SCC returned exit code {proc.returncode}; inspect {log}")
    if configure:
        print("[+] SCC configuration utility closed. Run again without --configure to scan.")
    else:
        print("[+] SCC process completed. Review its native results directory and the generated summary.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Windows SCAP/SCC audit orchestrator (read-only)")
    parser.add_argument("--scc", help="Full path to SCC cscc.exe or its installation directory")
    parser.add_argument("--list-content", type=Path, help="Inventory profile IDs from a SCAP XML or ZIP without running a scan")
    parser.add_argument("--output-dir", type=Path, default=Path("./windows_scap_reports"))
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--configure", action="store_true", help="Open SCC's interactive content/profile configuration")
    parser.add_argument("--allow-non-admin", action="store_true", help="Permit launch without elevation (results may be incomplete)")
    args = parser.parse_args(argv)
    try:
        if args.list_content:
            profiles = inventory_scap_content(args.list_content)
            if not profiles:
                print("No XCCDF profiles found in the supplied XML/archive.")
                return 2
            print(json.dumps(profiles, indent=2))
            print("\nWindows candidate is a text-based hint only; verify the platform/CPE applicability in the benchmark documentation.")
            return 0
        return run_audit(args.scc or "", args.output_dir, args.timeout, args.configure,
                         require_admin=not args.allow_non_admin)
    except AuditError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
