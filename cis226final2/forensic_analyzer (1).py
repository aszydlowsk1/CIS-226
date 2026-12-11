#!/usr/bin/env python3
"""
Read-only SHA-256 forensic file-integrity analyzer (version 2.0).

Compares a recovered evidence directory against a baseline inventory and
classifies every path as UNCHANGED, MODIFIED, MISSING or NEW. Evidence and
the baseline are only ever READ; every output is written to reports/.

Expected layout (the script and baseline_hashes.csv sit side by side):
    Forensics_Final/
        forensic_analyzer.py
        baseline_hashes.csv
        evidence/
        reports/            (created automatically)

Baseline CSV: needs a path column (relative_path / path / filepath /
filename) and a SHA-256 column (sha256 / original_hash / hash). Paths are
relative to the evidence directory; a leading "evidence/" is accepted.

Run:
    python forensic_analyzer.py
    python forensic_analyzer.py --help

Jupyter (start the notebook in this directory):
    import forensic_analyzer as fa
    fa.run_investigation()

Exit codes: 0 = completed and evidence verified unchanged,
            1 = input or runtime error, 2 = evidence/baseline integrity FAILED.

Requires Python 3.9 or newer. Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import platform
import re
import stat
import sys
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, Iterator, List, Optional, Tuple

TOOL_VERSION = "2.0"

try:
    BASE_DIR = Path(__file__).resolve().parent
except NameError:  # Jupyter / interactive: use the current working directory
    BASE_DIR = Path.cwd()

BASELINE_CSV = BASE_DIR / "baseline_hashes.csv"
EVIDENCE_DIR = BASE_DIR / "evidence"
REPORTS_DIR = BASE_DIR / "reports"
REPORT_CSV = REPORTS_DIR / "forensic_report.csv"
SUMMARY_TXT = REPORTS_DIR / "investigation_summary.txt"

CHUNK_SIZE = 1024 * 1024          # 1 MiB read buffer, reused for every chunk
DEFAULT_WORKERS = 4               # hashing threads (hashlib releases the GIL)
HASH_RE = re.compile(r"[0-9a-fA-F]{64}")
NA = "N/A"

STATUSES = ("UNCHANGED", "MODIFIED", "MISSING", "NEW", "UNREADABLE")
FLAGGED_ORDER = ("MODIFIED", "MISSING", "NEW", "UNREADABLE")

CSV_FIELDS = [
    "filename", "relative_path", "original_hash", "current_hash",
    "file_size_bytes", "last_modified", "classification", "notes",
]

# Metadata compared before and after the investigation to prove that the
# evidence was not altered. (Access time is deliberately excluded: merely
# reading a file may legitimately update it on some systems.)
INTEGRITY_FIELDS = ("current_hash", "file_size", "mtime_ns", "ctime_ns",
                    "mode", "inode", "error")

# Spreadsheet programs run cells that start with these characters as formulas.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class ForensicError(Exception):
    """Raised when the input package is invalid or cannot be analyzed."""


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def safe_text(value: object) -> str:
    """Escape control and unprintable characters before showing text.

    Filenames come from untrusted evidence: a name containing terminal escape
    sequences or newlines must not be able to disguise or inject output.
    """
    out = []
    for ch in str(value):
        if ch.isprintable():
            out.append(ch)
        else:
            out.append(repr(ch)[1:-1])   # e.g. \n, \x1b, \udc80
    return "".join(out)


def csv_safe(value: object) -> str:
    """Neutralize spreadsheet formula injection (a leading quote makes it text)."""
    text = str(value)
    return "'" + text if text.startswith(_CSV_FORMULA_PREFIXES) else text


def utc_iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat(timespec="seconds")


def _atomic_write(path: Path, write_fn: Callable, newline: Optional[str] = None) -> None:
    """Write to a temporary file in the same folder, then replace the target.

    A crash can never leave a half-written report behind.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        # backslashreplace: undecodable filenames cannot crash report writing
        with os.fdopen(fd, "w", newline=newline, encoding="utf-8",
                       errors="backslashreplace") as stream:
            write_fn(stream)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.chmod(temp_name, 0o644)
        except OSError:
            pass
        os.replace(temp_name, path)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


# --------------------------------------------------------------------------
# Baseline handling
# --------------------------------------------------------------------------
def normalize_relative_path(raw_path: str) -> str:
    """Normalize a baseline path safely to a POSIX evidence-relative path."""
    raw_path = raw_path.strip().replace("\\", "/")   # Windows separators
    if not raw_path:
        raise ForensicError("Baseline contains an empty file path.")
    if "\x00" in raw_path:
        raise ForensicError("Baseline path contains a NUL byte.")
    path = PurePosixPath(raw_path)
    if path.is_absolute() or re.match(r"^[A-Za-z]:", raw_path):
        raise ForensicError(f"Absolute path is not allowed in baseline: {raw_path}")
    parts = [p for p in path.parts if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ForensicError(f"Path traversal is not allowed in baseline: {raw_path}")
    if parts and parts[0].casefold() == "evidence":
        parts = parts[1:]
    if not parts:
        raise ForensicError(f"Invalid evidence-relative path: {raw_path}")
    return PurePosixPath(*parts).as_posix()


def load_baseline(csv_path: Path) -> Dict[str, dict]:
    """Load and validate baseline path/hash pairs; reject duplicate paths."""
    if not csv_path.is_file():
        raise FileNotFoundError(f"Baseline CSV not found: {csv_path}")

    baseline: Dict[str, dict] = {}
    try:
        with csv_path.open("r", newline="", encoding="utf-8-sig") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames:
                raise ForensicError("Baseline CSV is empty or has no header.")

            # Case-insensitive headers, with supported naming variations.
            headers = {name.strip().casefold(): name for name in reader.fieldnames if name}
            path_col = next((headers[k] for k in
                             ("relative_path", "path", "filepath", "filename")
                             if k in headers), None)
            hash_col = next((headers[k] for k in
                             ("sha256", "original_hash", "hash") if k in headers), None)
            if not path_col or not hash_col:
                raise ForensicError(
                    "Baseline needs a path column (relative_path/path/filepath/filename) "
                    "and a hash column (sha256/original_hash/hash)."
                )

            for line_num, row in enumerate(reader, start=2):
                raw_path = (row.get(path_col) or "").strip()
                raw_hash = (row.get(hash_col) or "").strip()
                if not raw_path and not raw_hash:
                    continue  # tolerate a fully blank CSV row
                try:
                    rel_path = normalize_relative_path(raw_path)
                except ForensicError as exc:
                    raise ForensicError(f"CSV line {line_num}: {exc}") from None
                if not HASH_RE.fullmatch(raw_hash):
                    raise ForensicError(
                        f"Invalid SHA-256 hash on CSV line {line_num}: {raw_hash!r}")
                if rel_path in baseline:
                    raise ForensicError(
                        f"Duplicate baseline path on CSV line {line_num}: {rel_path}")
                baseline[rel_path] = {
                    "filename": PurePosixPath(rel_path).name,
                    "original_hash": raw_hash.lower(),
                }
    except UnicodeDecodeError as exc:
        raise ForensicError(f"Baseline CSV is not valid UTF-8 text: {exc}") from None

    if not baseline:
        raise ForensicError("Baseline CSV contains no file entries.")
    return baseline


# --------------------------------------------------------------------------
# Evidence scanning (read-only)
# --------------------------------------------------------------------------
def _open_readonly(path: Path):
    """Open a file for unbuffered binary reading without ever writing.

    O_NOATIME (Linux) avoids updating the access time of evidence, and
    O_NOFOLLOW refuses to follow a symlink swapped in after the scan began.
    Both are used only where the operating system provides them.
    """
    base = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    if noatime:
        try:
            return os.fdopen(os.open(path, base | noatime), "rb", buffering=0)
        except PermissionError:   # O_NOATIME needs file ownership; fall back
            pass
    return os.fdopen(os.open(path, base), "rb", buffering=0)


def calculate_sha256(file_path: Path) -> str:
    """Hash file bytes in chunks using one reusable buffer (low memory)."""
    digest = hashlib.sha256()
    buffer = bytearray(CHUNK_SIZE)
    view = memoryview(buffer)
    with _open_readonly(file_path) as stream:
        while True:
            count = stream.readinto(view)
            if not count:
                break
            digest.update(view[:count])
    return digest.hexdigest()


def _walk_files(evidence_dir: Path, warnings: List[str]) -> Iterator[Path]:
    """Yield regular files in sorted order; never follow or hash symlinks.

    Anything skipped (symlinks, devices, unreadable folders) is recorded in
    `warnings` instead of aborting the whole investigation.
    """
    def on_error(exc: OSError) -> None:
        warnings.append(f"Could not read directory {safe_text(exc.filename)}: "
                        f"{exc.strerror or exc}")

    for root, dirs, files in os.walk(evidence_dir, followlinks=False, onerror=on_error):
        root_path = Path(root)
        kept = []
        for name in sorted(dirs):
            if (root_path / name).is_symlink():
                rel = (root_path / name).relative_to(evidence_dir).as_posix()
                warnings.append(f"Directory symlink skipped: {safe_text(rel)}")
            else:
                kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            path = root_path / name
            rel = safe_text(path.relative_to(evidence_dir).as_posix())
            try:
                mode = path.lstat().st_mode
            except OSError as exc:
                warnings.append(f"Could not stat {rel}: {exc.strerror or exc}")
                continue
            if stat.S_ISLNK(mode):
                warnings.append(f"Symlink skipped (not hashed): {rel}")
            elif not stat.S_ISREG(mode):
                warnings.append(f"Special file skipped (not a regular file): {rel}")
            else:
                yield path


def _stat_key(st: os.stat_result) -> tuple:
    return (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode, st.st_ino)


def _inspect_file(path: Path, evidence_dir: Path) -> Tuple[str, dict]:
    """Hash one file and capture its metadata. Never raises on file errors."""
    rel_path = path.relative_to(evidence_dir).as_posix()
    entry = {
        "filename": path.name, "relative_path": rel_path, "current_hash": None,
        "file_size": None, "file_size_bytes": None, "last_modified": None,
        "mtime_ns": None, "ctime_ns": None, "mode": None, "inode": None, "error": None,
    }
    try:
        before = path.lstat()
        entry.update(
            file_size=before.st_size, file_size_bytes=before.st_size,
            last_modified=utc_iso(before.st_mtime), mtime_ns=before.st_mtime_ns,
            ctime_ns=before.st_ctime_ns, mode=before.st_mode, inode=before.st_ino)
        digest = calculate_sha256(path)
        after = path.lstat()
    except OSError as exc:
        entry["error"] = f"{type(exc).__name__}: {exc.strerror or exc}"
        return rel_path, entry
    # Stat before and after hashing to catch changes while the file is read.
    if _stat_key(before) != _stat_key(after):
        entry["error"] = "File changed while it was being hashed"
        return rel_path, entry
    entry["current_hash"] = digest
    return rel_path, entry


def get_evidence_snapshot(evidence_dir: Path, workers: Optional[int] = None,
                          warnings: Optional[List[str]] = None) -> Dict[str, dict]:
    """Capture SHA-256, size, timestamps and mode for every evidence file."""
    if not evidence_dir.is_dir():
        raise NotADirectoryError(f"Evidence directory not found: {evidence_dir}")
    warnings = warnings if warnings is not None else []

    paths = list(_walk_files(evidence_dir, warnings))
    workers = max(1, min(workers or DEFAULT_WORKERS, len(paths) or 1))
    if workers == 1:
        pairs = [_inspect_file(p, evidence_dir) for p in paths]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            pairs = list(pool.map(lambda p: _inspect_file(p, evidence_dir), paths))
    return dict(pairs)


def find_integrity_differences(pre_scan: dict, post_scan: dict) -> List[str]:
    """Describe every difference between two evidence snapshots."""
    diffs: List[str] = []
    for rel_path in sorted(pre_scan.keys() - post_scan.keys()):
        diffs.append(f"{safe_text(rel_path)}: present before, missing after")
    for rel_path in sorted(post_scan.keys() - pre_scan.keys()):
        diffs.append(f"{safe_text(rel_path)}: appeared during the investigation")
    for rel_path in sorted(pre_scan.keys() & post_scan.keys()):
        before, after = pre_scan[rel_path], post_scan[rel_path]
        changed = [key for key in INTEGRITY_FIELDS if before.get(key) != after.get(key)]
        if changed:
            diffs.append(f"{safe_text(rel_path)}: changed {', '.join(changed)}")
    return diffs


def verify_evidence_integrity(pre_scan: dict, post_scan: dict) -> bool:
    """True only if file set, hashes, sizes and timestamps are identical."""
    return not find_integrity_differences(pre_scan, post_scan)


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------
def _limited(items: List[str], limit: int = 3) -> str:
    shown = ", ".join(safe_text(i) for i in items[:limit])
    extra = len(items) - limit
    return shown + (f" and {extra} more" if extra > 0 else "")


def _build_notes(status: str, rel_path: str, current: Optional[dict],
                 baseline: dict, evidence: dict, baseline_by_hash: dict,
                 evidence_by_hash: dict, missing_by_casefold: dict) -> str:
    """Investigative hints; they never change the classification itself."""
    notes: List[str] = []
    if current and current.get("error"):
        notes.append(f"Could not be hashed reliably ({current['error']}); manual review needed")

    if status in ("NEW", "MODIFIED"):
        digest = current["current_hash"]
        renamed = [p for p in baseline_by_hash.get(digest, [])
                   if p != rel_path and p not in evidence]
        copied = [p for p in baseline_by_hash.get(digest, [])
                  if p != rel_path and p in evidence]
        if renamed:
            notes.append(f"Content matches baseline hash of MISSING file {_limited(renamed)}: "
                         "possible rename or move")
        if copied:
            notes.append(f"Content matches baseline hash of {_limited(copied)}: "
                         "possible copy or content swap")
    if status == "NEW":
        twin = missing_by_casefold.get(rel_path.casefold())
        if twin:
            notes.append(f"Path differs only by letter case from MISSING baseline path {twin}")
    if status == "MISSING":
        digest = baseline[rel_path]["original_hash"]
        moved = [p for p in evidence_by_hash.get(digest, []) if p not in baseline]
        if moved:
            notes.append(f"Same content found at NEW path {_limited(moved)}: "
                         "possible rename or move")
    return "; ".join(notes)


def classify_files(baseline: dict, evidence: dict) -> Tuple[List[dict], Counter]:
    """Return sorted per-file results (with investigative notes) and counts."""
    results: List[dict] = []
    counts = Counter({status: 0 for status in STATUSES})

    baseline_by_hash: Dict[str, List[str]] = defaultdict(list)
    for rel_path, info in baseline.items():
        baseline_by_hash[info["original_hash"]].append(rel_path)
    evidence_by_hash: Dict[str, List[str]] = defaultdict(list)
    for rel_path, info in evidence.items():
        if info.get("current_hash"):
            evidence_by_hash[info["current_hash"]].append(rel_path)
    missing_by_casefold = {p.casefold(): p for p in baseline if p not in evidence}

    def show(value: object) -> object:
        return NA if value is None else value

    for rel_path in sorted(set(baseline) | set(evidence)):
        base = baseline.get(rel_path)
        current = evidence.get(rel_path)

        if current is not None and current.get("error"):
            status = "UNREADABLE"
        elif base and current:
            status = "UNCHANGED" if base["original_hash"] == current["current_hash"] else "MODIFIED"
        elif base:
            status = "MISSING"
        else:
            status = "NEW"

        results.append({
            "filename": (current or base)["filename"],
            "relative_path": rel_path,
            "original_hash": base["original_hash"] if base else NA,
            "current_hash": show(current.get("current_hash")) if current else NA,
            "file_size_bytes": show(current.get("file_size_bytes")) if current else NA,
            "last_modified": show(current.get("last_modified")) if current else NA,
            "classification": status,
            "notes": _build_notes(status, rel_path, current, baseline, evidence,
                                  baseline_by_hash, evidence_by_hash, missing_by_casefold),
        })
        counts[status] += 1
    return results, counts


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------
def write_csv_report(report_path: Path, results: List[dict]) -> None:
    """Write the report atomically (temp file, then replace)."""
    def write(stream) -> None:
        writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in results:
            safe_row = dict(row)
            for key in ("filename", "relative_path", "notes"):
                safe_row[key] = csv_safe(row[key])
            writer.writerow(safe_row)
    _atomic_write(report_path, write, newline="")


def format_table(results: List[dict], full_hashes: bool = False) -> str:
    """Compact table of every file (hashes shortened unless full_hashes)."""
    def short(value: str) -> str:
        return value if full_hashes or value == NA else value[:12]

    headers = ["CLASS", "FILENAME", "RELATIVE_PATH", "SIZE", "LAST_MODIFIED_UTC",
               "ORIGINAL_HASH", "CURRENT_HASH"]
    rows = [[r["classification"], safe_text(r["filename"]), safe_text(r["relative_path"]),
             str(r["file_size_bytes"]), str(r["last_modified"]),
             short(r["original_hash"]), short(r["current_hash"])] for r in results]
    widths = [max([len(h)] + [len(row[i]) for row in rows]) for i, h in enumerate(headers)]

    def line(cells: List[str]) -> str:
        return " | ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()

    return "\n".join([line(headers), "-+-".join("-" * w for w in widths)]
                     + [line(row) for row in rows])


def build_summary(meta: dict, results: List[dict], counts: Counter) -> str:
    """Build the plain-text investigation summary."""
    findings = counts["MODIFIED"] + counts["MISSING"] + counts["NEW"]

    def verdict(flag: bool) -> str:
        return "PASSED" if flag else "FAILED"

    rule, thin = "=" * 72, "-" * 72
    lines = [
        rule, "DIGITAL FORENSICS INVESTIGATION SUMMARY", rule,
        f"Tool Version                 : {TOOL_VERSION}",
        f"Investigation Started (UTC)  : {meta['started']}",
        f"Investigation Finished (UTC) : {meta['finished']}",
        f"Duration (seconds)           : {meta['duration']:.2f}",
        f"Python / Platform            : {platform.python_version()} / {platform.platform()}",
        "Hash Algorithm               : SHA-256",
        f"Baseline File                : {meta['baseline_path']}",
        f"Baseline File SHA-256        : {meta['baseline_hash']}",
        f"Evidence Directory           : {meta['evidence_path']}",
        f"CSV Report                   : {meta['report_path']}",
        f"CSV Report SHA-256           : {meta['report_hash']}",
        thin,
        f"Baseline Files               : {meta['baseline_count']}",
        f"Recovered Files Scanned      : {meta['evidence_count']}",
        thin,
        f"UNCHANGED                    : {counts['UNCHANGED']}",
        f"MODIFIED                     : {counts['MODIFIED']}",
        f"MISSING                      : {counts['MISSING']}",
        f"NEW                          : {counts['NEW']}",
    ]
    if counts["UNREADABLE"]:
        lines.append(f"UNREADABLE (manual review)   : {counts['UNREADABLE']}")
    lines += [
        f"TOTAL FORENSIC FINDINGS      : {findings}",
        thin,
        "EVIDENCE PRESERVATION CHECKS (before vs after the investigation)",
        f"Evidence integrity           : {verdict(meta['evidence_ok'])} "
        f"({meta['evidence_count']} files: hash, size, mtime, ctime, mode, inode)",
        f"Baseline file integrity      : {verdict(meta['baseline_ok'])}",
        "Evidence opened read-only    : yes (no write operations on evidence)",
    ]
    for diff in meta["integrity_diffs"][:20]:
        lines.append(f"  DIFFERENCE: {diff}")
    if len(meta["integrity_diffs"]) > 20:
        lines.append(f"  ... and {len(meta['integrity_diffs']) - 20} more differences")

    if meta["warnings"]:
        lines += [thin, "WARNINGS"]
        lines += [f"  - {w}" for w in meta["warnings"]]

    flagged = [r for r in results if r["classification"] != "UNCHANGED"]
    lines += [thin, "FLAGGED ITEMS (MODIFIED / MISSING / NEW / UNREADABLE)"]
    if not flagged:
        lines.append("  None.")
    for status in FLAGGED_ORDER:
        for row in (r for r in flagged if r["classification"] == status):
            lines += [
                "",
                f"[{status}] {safe_text(row['relative_path'])}",
                f"    Filename      : {safe_text(row['filename'])}",
                f"    Original hash : {row['original_hash']}",
                f"    Current hash  : {row['current_hash']}",
                f"    Size (bytes)  : {row['file_size_bytes']}",
                f"    Last modified : {row['last_modified']}",
            ]
            if row["notes"]:
                lines.append(f"    Notes         : {row['notes']}")

    lines += [
        "", thin, "INTERPRETATION NOTES",
        "  - A hash mismatch proves the bytes differ from the baseline. It does NOT",
        "    show who changed the file, when, or why: updates, log rotation,",
        "    backup/restore, line-ending or encoding changes and corruption all",
        "    change hashes. NEW and MISSING files are likewise not proof of intent.",
        "  - MISSING means absent from the recovered evidence; it may have been",
        "    deleted or simply not recovered.",
        "  - Timestamps are file-system metadata; they can be altered or reset by",
        "    copying or extracting the evidence. Corroborate with other sources.",
        "  - Rename/copy notes are hints based on identical hashes, not conclusions.",
        rule,
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------
def _is_inside(path: Path, folder: Path) -> bool:
    return path.resolve().is_relative_to(folder.resolve())


def run_investigation(baseline_csv: Path = BASELINE_CSV,
                      evidence_dir: Path = EVIDENCE_DIR,
                      report_csv: Path = REPORT_CSV,
                      summary_txt: Path = SUMMARY_TXT,
                      workers: Optional[int] = None,
                      quiet: bool = False,
                      full_hashes: bool = False) -> int:
    """Run the analysis. Evidence is only read; reports are written elsewhere."""
    baseline_csv, evidence_dir = Path(baseline_csv), Path(evidence_dir)
    report_csv, summary_txt = Path(report_csv), Path(summary_txt)

    if not baseline_csv.is_file():
        raise FileNotFoundError(f"Baseline file not found: {baseline_csv}")
    if not evidence_dir.is_dir():
        raise NotADirectoryError(f"Evidence directory not found: {evidence_dir}")
    if _is_inside(report_csv, evidence_dir) or _is_inside(summary_txt, evidence_dir):
        raise ForensicError("Report output must not be inside the evidence directory.")
    if _is_inside(baseline_csv, evidence_dir):
        raise ForensicError("The baseline file must not be inside the evidence directory.")
    if baseline_csv.resolve() in (report_csv.resolve(), summary_txt.resolve()):
        raise ForensicError("Report output must not overwrite the baseline file.")

    clock = time.perf_counter()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")

    baseline_hash_before = calculate_sha256(baseline_csv)
    baseline = load_baseline(baseline_csv)

    warnings_pre: List[str] = []
    pre_scan = get_evidence_snapshot(evidence_dir, workers, warnings_pre)
    results, counts = classify_files(baseline, pre_scan)

    # Write the report outside the evidence, then rescan and compare.
    write_csv_report(report_csv, results)
    warnings_post: List[str] = []
    post_scan = get_evidence_snapshot(evidence_dir, workers, warnings_post)

    integrity_diffs = find_integrity_differences(pre_scan, post_scan)
    if sorted(warnings_pre) != sorted(warnings_post):
        integrity_diffs.append("Skipped items (symlinks/special files) changed between scans")
    evidence_ok = not integrity_diffs
    baseline_hash_after = calculate_sha256(baseline_csv)
    baseline_ok = baseline_hash_before == baseline_hash_after

    meta = {
        "started": started,
        "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration": time.perf_counter() - clock,
        "baseline_path": baseline_csv.resolve(),
        "baseline_hash": baseline_hash_after,
        "evidence_path": evidence_dir.resolve(),
        "report_path": report_csv.resolve(),
        "report_hash": calculate_sha256(report_csv),
        "baseline_count": len(baseline),
        "evidence_count": len(pre_scan),
        "evidence_ok": evidence_ok,
        "baseline_ok": baseline_ok,
        "integrity_diffs": integrity_diffs,
        "warnings": warnings_pre,
    }
    summary = build_summary(meta, results, counts)
    _atomic_write(summary_txt, lambda stream: stream.write(summary + "\n"))

    if not quiet:
        print(format_table(results, full_hashes))
        print()
        print(summary)
    if not (evidence_ok and baseline_ok):
        print("\nWARNING: Integrity verification FAILED - see the summary file.",
              file=sys.stderr)
        return 2
    return 0


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only SHA-256 forensic comparison of evidence against a baseline.")
    parser.add_argument("--baseline", type=Path, default=BASELINE_CSV, help="baseline CSV")
    parser.add_argument("--evidence", type=Path, default=EVIDENCE_DIR, help="evidence folder")
    parser.add_argument("--report", type=Path, default=REPORT_CSV, help="CSV report to write")
    parser.add_argument("--summary", type=Path, default=SUMMARY_TXT, help="summary to write")
    parser.add_argument("--workers", type=int, default=None,
                        help=f"hashing threads (default {DEFAULT_WORKERS})")
    parser.add_argument("--quiet", action="store_true",
                        help="no console output (reports are still written)")
    parser.add_argument("--full-hashes", action="store_true",
                        help="show complete hashes in the console table")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    try:
        return run_investigation(args.baseline, args.evidence, args.report, args.summary,
                                 workers=args.workers, quiet=args.quiet,
                                 full_hashes=args.full_hashes)
    except (ForensicError, OSError, csv.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
