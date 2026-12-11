"""
Automated File Scanning and Remediation
---------------------------------------
Scans every .txt file in the text_files folder for the whole word
"malicious" (case-insensitive), reports each hit (file, line number,
original line, corrected line), removes only that word, saves the file,
then re-scans everything to verify the removal.

Standard library only. Works on Windows and macOS.
Usage: python scan.py [optional_path_to_text_files_folder]
"""

import hashlib
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

TARGET_WORD = "malicious"
ENCODING = "utf-8-sig"   # reads UTF-8 with or without a BOM
EXPECTED_FILES = 100


def find_txt_files(folder):
    """Return every .txt file in the folder (any capitalization), sorted."""
    return sorted(
        p for p in folder.iterdir()
        if p.is_file() and p.suffix.lower() == ".txt"
    )


def read_lines(path):
    """Read a file as a list of lines, keeping original line endings."""
    with path.open("r", encoding=ENCODING, newline="") as f:
        return f.readlines()


def sha256_of(path):
    """Hash a file's raw bytes (used to prove untouched files stay untouched)."""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def has_bom(path):
    """True if the file starts with a UTF-8 byte order mark."""
    with path.open("rb") as f:
        return f.read(3) == b"\xef\xbb\xbf"


def save_safely(path, lines, bom=False):
    """Write to a temp file in the same folder, then swap it in.
    The original is only replaced after the write fully succeeds."""
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8-sig" if bom else "utf-8", newline="",
            dir=path.parent, prefix=".tmp_", suffix=".part", delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.writelines(lines)
        shutil.copymode(path, temp_path)   # keep original permissions
        os.replace(temp_path, path)
    except OSError:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()
        raise


def scan_and_remediate(directory_path, target_word=TARGET_WORD):
    folder = Path(directory_path)

    print("=" * 64)
    print("AUTOMATED FILE SCANNING AND REMEDIATION")
    print("=" * 64)

    # 1. Validate the directory
    if not folder.is_dir():
        print(f"[ERROR] Directory not found: {folder}")
        return False

    # 2. Locate all TXT files
    txt_files = find_txt_files(folder)
    print(f"Directory        : {folder}")
    print(f"Files discovered : {len(txt_files)}")
    print(f"Target indicator : {target_word}")
    if not txt_files:
        print("[ERROR] No .txt files found.")
        return False
    if len(txt_files) != EXPECTED_FILES:
        print(f"[WARNING] Expected {EXPECTED_FILES} files, found {len(txt_files)}.")

    # 3. Case-insensitive WHOLE-WORD pattern ("maliciously" is not matched)
    pattern = re.compile(rf"\b{re.escape(target_word)}\b", re.IGNORECASE)

    # Removal pattern: deletes the word plus ONE adjoining space so the
    # sentence does not end up with a double space. Nothing else is touched.
    w = rf"\b{re.escape(target_word)}\b"
    removal = re.compile(
        rf"{w}[ ]|[ ]{w}(?=[^\w ]|\r|\n|$)|{w}", re.IGNORECASE
    )

    # Baseline hashes of every file before any change
    before_hashes = {}
    for p in txt_files:
        try:
            before_hashes[p] = sha256_of(p)
        except OSError as error:
            print(f"[ERROR] Cannot hash {p.name}: {error}")

    detections = []
    expected_content = {}      # path -> exact text we intend to be saved
    read_errors = []
    save_errors = []
    modified_files = []
    total_found = 0

    # 4. Scan, report data, and build corrected lines
    for path in txt_files:
        try:
            lines = read_lines(path)
        except (OSError, UnicodeDecodeError) as error:
            print(f"[ERROR] Could not read {path.name}: {error}")
            read_errors.append(path.name)
            continue

        updated = []
        changed = False
        for line_num, line in enumerate(lines, start=1):    # 1-based
            count = len(pattern.findall(line))
            if count:
                corrected = removal.sub("", line)           # remove only the word
                detections.append({
                    "file": path.name,
                    "line": line_num,
                    "count": count,
                    "original": line.rstrip("\r\n"),
                    "corrected": corrected.rstrip("\r\n"),
                })
                updated.append(corrected)
                total_found += count
                changed = True
            else:
                updated.append(line)

        # 5. Save only files that actually had a detection
        if changed:
            try:
                save_safely(path, updated, bom=has_bom(path))
                modified_files.append(path)
                expected_content[path] = "".join(updated)
            except OSError as error:
                print(f"[ERROR] Could not save {path.name}: {error}")
                save_errors.append(path.name)

    # 6. Investigation report
    print("\n--- INVESTIGATION REPORT ---")
    if not detections:
        print(f"No occurrences of '{target_word}' were detected.")
    for item in detections:
        print(f"\nFile Name      : {item['file']}")
        print(f"Line Number    : {item['line']}")
        print(f"Occurrences    : {item['count']}")
        print(f"Original Line  : {item['original']}")
        print(f"Corrected Line : {item['corrected']}")

    # 7. Verification rescan (fresh file listing, fresh read from disk)
    print("\n--- VERIFICATION RESCAN ---")
    rescan_files = find_txt_files(folder)
    remaining = []
    verify_errors = []
    content_mismatch = []

    for path in rescan_files:
        try:
            lines = read_lines(path)
        except (OSError, UnicodeDecodeError) as error:
            print(f"[ERROR] Verification failed for {path.name}: {error}")
            verify_errors.append(path.name)
            continue
        for line_num, line in enumerate(lines, start=1):
            if pattern.search(line):
                remaining.append((path.name, line_num))
        # The saved file must be exactly what we intended to write
        if path in expected_content and "".join(lines) != expected_content[path]:
            content_mismatch.append(path.name)

    # Files that were NOT modified must be byte-for-byte identical
    unrelated_changed = []
    for path, old_hash in before_hashes.items():
        if path in modified_files:
            continue
        try:
            if sha256_of(path) != old_hash:
                unrelated_changed.append(path.name)
        except OSError:
            unrelated_changed.append(path.name)

    leftover_temp = sorted(p.name for p in folder.glob(".tmp_*"))

    print(f"Files rescanned          : {len(rescan_files)}")
    print(f"Occurrences still found  : {len(remaining)}")
    print(f"Saved-content mismatches : {len(content_mismatch)}")
    print(f"Unrelated files changed  : {len(unrelated_changed)}")

    # 8. Summary
    print("\n--- REMEDIATION SUMMARY ---")
    print(f"Files scanned       : {len(txt_files)}")
    print(f"Occurrences found   : {total_found}")
    print(f"Files modified      : {len(modified_files)}")
    print(f"Occurrences removed : {total_found if not save_errors else 'see errors'}")

    # 9. Final status: success is reported ONLY if every check passed
    print("\n--- FINAL STATUS ---")
    problems = (remaining or verify_errors or read_errors or save_errors
                or content_mismatch or unrelated_changed or leftover_temp
                or len(rescan_files) != len(txt_files))

    if problems:
        print("[FAILED] Remediation could not be fully verified.")
        for name, line_num in remaining:
            print(f"  Still detected  : {name}, line {line_num}")
        for label, items in (
            ("Read errors", read_errors), ("Save errors", save_errors),
            ("Verification errors", verify_errors),
            ("Saved-content mismatches", content_mismatch),
            ("Unrelated files changed", unrelated_changed),
            ("Leftover temp files", leftover_temp),
        ):
            if items:
                print(f"  {label}: {items}")
        return False

    if total_found == 0:
        print(f"[CLEAN] No instances of '{target_word}' were found; nothing to remove.")
    else:
        print(f"[SUCCESS] {total_found} instance(s) of '{target_word}' removed "
              f"from {len(modified_files)} file(s).")
        print("Verified: rescan found 0 remaining, saved files match the corrected "
              "text, and all other files are unchanged.")
    return True


if __name__ == "__main__":
    # Folder layout:
    #   Cybersecurity_Final/
    #       scan.py
    #       text_files/  (document_001.txt ... document_100.txt)
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent / "text_files"
    sys.exit(0 if scan_and_remediate(target) else 1)
