"""
Project 1: Failed Logon Detection and Account Triage

Reads a Windows authentication event log CSV, validates it, summarizes
Events 4624 / 4625 / 4634, flags repeated failed logons with a configurable
threshold and rolling time window, verifies the results with an independent
method (Python's native csv module), and exports a review queue and a
management summary.

Design rule: the program reports RAW EVIDENCE (counts, times, accounts,
source IPs, CSV line numbers) separately from ANALYST INTERPRETATION
(plain-language review notes). It never declares a user or IP address
to be a threat. Every flagged item is only a candidate for human review.

Usage:
    python failed_logon_triage.py
    python failed_logon_triage.py --input windows_authentication_1000_events.csv
    python failed_logon_triage.py --threshold 5 --window 10
    python failed_logon_triage.py --self-test
"""

import argparse
import csv
import ipaddress
import logging
import sys
import tempfile
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd


# ============================================================
# CONFIGURATION
# ============================================================

INPUT_CSV = "windows_authentication_1000_events.csv"
OUTPUT_DIR = "."

FAILURE_THRESHOLD = 5          # failures needed to flag an account/IP pair
TIME_WINDOW_MINUTES = 10       # rolling window length (inclusive)

# Standard column names used inside the program.
COL_TIME = "Timestamp"
COL_EVENT_ID = "EventID"
COL_USER = "Account"
COL_IP = "SourceIP"
COL_COMPUTER = "Computer"
COL_LINE = "Source_CSV_Line"   # added by the program: line number in the CSV

# Alternate (raw Windows export) column names that are renamed on load.
COLUMN_ALIASES = {
    "TimeCreated": COL_TIME,
    "TargetUserName": COL_USER,
    "IpAddress": COL_IP,
    "WorkstationName": COL_COMPUTER,
}

TARGET_EVENTS = [4624, 4625, 4634]

EVENT_LABELS = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4634: "Account Logoff",
}

# Placeholder usernames that cannot be tied to a real account (lowercase).
EXCLUDED_USERS = {"-", "nan", "none", "anonymous logon", ""}

OUTPUT_QUEUE = "detailed_review_queue.csv"
OUTPUT_SUMMARY = "management_summary.txt"
OUTPUT_EVENT_SUMMARY = "event_summary.csv"

QUEUE_COLUMNS = [
    "Observed_Account",
    "Observed_Source_IP",
    "Window_Start",
    "Window_End",
    "Raw_Failure_Count_In_Window",
    "Total_Failures_For_Pair",
    "Computers_In_Window",
    "Evidence_CSV_Lines",
    "Threshold",
    "Window_Minutes",
    "Triage_Priority",
    "Analyst_Interpretation",
]

# Words the reports must never contain (the program makes no claims of intent).
FORBIDDEN_WORDS = ["malicious", "attacker", "hacker", "intruder", "compromised"]

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


# ============================================================
# SHARED HELPERS
# ============================================================

def normalize_ip(value):
    """Return a clean IP string, 'UNKNOWN' if blank, 'INVALID_IP' if bad."""
    value = str(value).strip()

    if value in ("", "-", "nan", "NaN", "None"):
        return "UNKNOWN"

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return "INVALID_IP"


def sanitize_cell(value):
    """
    Neutralize spreadsheet formula injection. Log fields are untrusted;
    a cell starting with = + - @ (or tab/CR) can run as a formula when the
    exported CSV is opened in Excel, so a leading apostrophe is added.
    """
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def sanitize_dataframe(df):
    """Return a copy of df with every text cell made formula-safe."""
    safe = df.copy()

    for col in safe.columns:
        series = safe[col]
        if (
            pd.api.types.is_object_dtype(series)
            or pd.api.types.is_string_dtype(series)
        ):
            safe[col] = series.map(sanitize_cell)

    return safe


def parse_timestamp_native(text):
    """Parse a timestamp with the standard datetime module (UTC aware)."""
    text = str(text).strip()

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


# ============================================================
# 1. VALIDATE AND LOAD CSV
# ============================================================

def load_and_validate_csv(filepath):
    """
    Load the event log CSV and validate it before any analysis:
    file exists, required columns exist, timestamps parse, Event IDs are
    whole numbers 0-65535, usernames are trimmed, IPs are valid or marked.

    Returns (clean_dataframe, stats_dictionary).
    """

    filepath = Path(filepath)

    if not filepath.exists():
        raise FileNotFoundError(f"Input file not found: {filepath}")

    if not filepath.is_file():
        raise ValueError(f"Input path is not a file: {filepath}")

    try:
        df = pd.read_csv(
            filepath,
            dtype=str,
            encoding="utf-8-sig",
            keep_default_na=False,
            on_bad_lines="error",
        )
    except Exception as exc:
        raise RuntimeError(f"Unable to read CSV: {exc}") from exc

    # Accept raw Windows export column names as well.
    rename_map = {
        alias: target
        for alias, target in COLUMN_ALIASES.items()
        if alias in df.columns and target not in df.columns
    }
    df = df.rename(columns=rename_map)

    required_cols = [COL_TIME, COL_EVENT_ID, COL_USER, COL_IP]
    missing_cols = [c for c in required_cols if c not in df.columns]

    if missing_cols:
        raise ValueError(f"Missing required CSV columns: {missing_cols}")

    if df.empty:
        raise ValueError("The input CSV contains no records.")

    if COL_COMPUTER not in df.columns:
        df[COL_COMPUTER] = "UNKNOWN"

    rows_read = len(df)

    # Remember where each row came from (header is line 1).
    df[COL_LINE] = df.index + 2

    df[COL_TIME] = pd.to_datetime(df[COL_TIME], errors="coerce", utc=True)
    df[COL_EVENT_ID] = pd.to_numeric(df[COL_EVENT_ID], errors="coerce")

    df = df.dropna(subset=[COL_TIME, COL_EVENT_ID]).copy()

    df = df[
        df[COL_EVENT_ID].between(0, 65535) & (df[COL_EVENT_ID] % 1 == 0)
    ].copy()

    df[COL_EVENT_ID] = df[COL_EVENT_ID].astype(int)

    df[COL_USER] = df[COL_USER].astype(str).str.strip()
    df[COL_COMPUTER] = df[COL_COMPUTER].astype(str).str.strip()
    df[COL_IP] = df[COL_IP].apply(normalize_ip)

    rows_dropped = rows_read - len(df)

    if rows_dropped:
        logging.warning(
            "Dropped %d records with invalid timestamps or Event IDs.",
            rows_dropped,
        )

    if df.empty:
        raise ValueError("No valid event records remain after validation.")

    stats = {
        "rows_read": rows_read,
        "rows_valid": len(df),
        "rows_dropped": rows_dropped,
        "unknown_ip_rows": int((df[COL_IP] == "UNKNOWN").sum()),
        "invalid_ip_rows": int((df[COL_IP] == "INVALID_IP").sum()),
    }

    logging.info(
        "Validation complete: %d of %d records are valid.",
        stats["rows_valid"],
        stats["rows_read"],
    )

    return df.reset_index(drop=True), stats


# ============================================================
# 2. FILTER AND SUMMARIZE EVENTS
# ============================================================

def filter_and_summarize(df):
    """
    Keep Events 4624, 4625, 4634 and count each one.
    Every target event appears in the summary, even with a count of 0.
    """

    filtered_df = df[df[COL_EVENT_ID].isin(TARGET_EVENTS)].copy()

    filtered_df["EventDescription"] = filtered_df[COL_EVENT_ID].map(EVENT_LABELS)

    counts = filtered_df[COL_EVENT_ID].value_counts()

    summary = pd.DataFrame(
        {
            COL_EVENT_ID: TARGET_EVENTS,
            "EventDescription": [EVENT_LABELS[e] for e in TARGET_EVENTS],
            "EventCount": [int(counts.get(e, 0)) for e in TARGET_EVENTS],
        }
    )

    return filtered_df, summary


# ============================================================
# 3. DETECT REPEATED FAILED LOGONS
# ============================================================

def detect_repeated_failures(
    df,
    threshold=FAILURE_THRESHOLD,
    window_minutes=TIME_WINDOW_MINUTES,
):
    """
    Flag account / source-IP pairs whose failed logons (Event 4625) reach
    the threshold inside a rolling window (window length is inclusive).

    - Accounts are compared case-insensitively.
    - Placeholder usernames are skipped.
    - Each pair produces at most one row, using its PEAK window.
    - Output is a triage queue for human review, not a finding of intent.
    """

    if threshold < 2:
        raise ValueError("Failure threshold must be at least 2.")

    if window_minutes <= 0:
        raise ValueError("Time window must be greater than zero.")

    failures = df[df[COL_EVENT_ID] == 4625].copy()

    failures["_user_key"] = failures[COL_USER].astype(str).str.strip().str.lower()

    excluded_count = int(failures["_user_key"].isin(EXCLUDED_USERS).sum())
    if excluded_count:
        logging.info(
            "Skipped %d failed logons with placeholder usernames.",
            excluded_count,
        )

    failures = failures[~failures["_user_key"].isin(EXCLUDED_USERS)]
    failures = failures.sort_values(COL_TIME, kind="stable")

    window_delta = timedelta(minutes=window_minutes)
    records = []

    for (user_key, ip), group in failures.groupby(
        ["_user_key", COL_IP], sort=True
    ):
        times = group[COL_TIME].tolist()
        n = len(times)

        if n < threshold:
            continue

        best_count = 0
        best_left = 0
        best_right = 0
        right = 0

        # Two-pointer rolling window; keep the busiest window.
        for left in range(n):
            if right < left:
                right = left

            window_end = times[left] + window_delta

            while right < n and times[right] <= window_end:
                right += 1

            count = right - left

            if count > best_count:
                best_count = count
                best_left = left
                best_right = right

        if best_count < threshold:
            continue

        window_rows = group.iloc[best_left:best_right]

        lines = window_rows[COL_LINE].tolist()
        shown = ";".join(str(x) for x in lines[:25])
        if len(lines) > 25:
            shown += f";...(+{len(lines) - 25} more)"

        computers = ";".join(sorted(set(window_rows[COL_COMPUTER].astype(str))))

        priority = "High" if best_count >= threshold * 2 else "Medium"

        records.append(
            {
                "Observed_Account": window_rows[COL_USER].iloc[0],
                "Observed_Source_IP": ip,
                "Window_Start": times[best_left],
                "Window_End": times[best_right - 1],
                "Raw_Failure_Count_In_Window": best_count,
                "Total_Failures_For_Pair": n,
                "Computers_In_Window": computers,
                "Evidence_CSV_Lines": shown,
                "Threshold": threshold,
                "Window_Minutes": window_minutes,
                "Triage_Priority": priority,
                "Analyst_Interpretation": (
                    f"Observed {best_count} failed authentication attempts "
                    f"(Event 4625) within {window_minutes} minutes for this "
                    f"account and source IP. Review for password entry "
                    f"errors, cached or expired credentials, misconfigured "
                    f"services or scheduled tasks, shared workstation use, "
                    f"or automated credential testing. The log alone does "
                    f"not show the cause or the intent. Priority reflects "
                    f"review order only."
                ),
            }
        )

    queue = pd.DataFrame(records, columns=QUEUE_COLUMNS)

    if not queue.empty:
        queue = queue.sort_values(
            by=["Raw_Failure_Count_In_Window", "Window_Start", "Observed_Account"],
            ascending=[False, True, True],
        ).reset_index(drop=True)

    queue.insert(0, "Review_ID", [f"RQ-{i + 1:03d}" for i in range(len(queue))])

    return queue


# ============================================================
# 4. INDEPENDENT VERIFICATION (native csv module, no Pandas)
# ============================================================

def native_column_map(fieldnames):
    """Map standard column names to the names actually used in the file."""
    fieldnames = list(fieldnames or [])
    mapping = {}

    for std in (COL_TIME, COL_EVENT_ID, COL_USER, COL_IP, COL_COMPUTER):
        if std in fieldnames:
            mapping[std] = std
            continue
        for alias, target in COLUMN_ALIASES.items():
            if target == std and alias in fieldnames:
                mapping[std] = alias
                break

    missing = [c for c in (COL_TIME, COL_EVENT_ID, COL_USER, COL_IP) if c not in mapping]
    if missing:
        raise ValueError(f"Verification: missing required columns: {missing}")

    return mapping


def independent_verification(
    filepath,
    pandas_filtered_df,
    pandas_summary,
    review_queue_df,
    valid_rows,
    threshold=FAILURE_THRESHOLD,
    window_minutes=TIME_WINDOW_MINUTES,
):
    """
    Re-check the Pandas results with Python's csv, datetime, and deque
    (no Pandas). Three comparisons:

      A. Aggregate counts: Event 4624, 4625, 4634 and total valid rows.
      B. Five source rows spread across the file, matched by CSV line
         number on event, account, IP, computer, and timestamp.
      C. The review queue, re-derived with a different algorithm
         (deque sliding window) and compared pair by pair.

    Returns True only if every comparison matches.
    """

    native_counts = {event_id: 0 for event_id in TARGET_EVENTS}
    native_valid_total = 0
    native_target_rows = {}

    with open(filepath, mode="r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        cols = native_column_map(reader.fieldnames)

        for line_no, row in enumerate(reader, start=2):
            timestamp = parse_timestamp_native(row.get(cols[COL_TIME]) or "")
            if timestamp is None:
                continue

            try:
                event_float = float((row.get(cols[COL_EVENT_ID]) or "").strip())
            except ValueError:
                continue

            if not event_float.is_integer() or not 0 <= event_float <= 65535:
                continue

            event_id = int(event_float)
            native_valid_total += 1

            if event_id not in native_counts:
                continue

            native_counts[event_id] += 1

            computer_col = cols.get(COL_COMPUTER)
            native_target_rows[line_no] = {
                COL_EVENT_ID: event_id,
                COL_USER: (row.get(cols[COL_USER]) or "").strip(),
                COL_IP: normalize_ip(row.get(cols[COL_IP]) or ""),
                COL_COMPUTER: (
                    (row.get(computer_col) or "").strip() if computer_col else "UNKNOWN"
                ),
                COL_TIME: timestamp,
            }

    all_ok = True

    # ---- A. Aggregate counts ------------------------------------
    print("\n[A] Aggregate count comparison (Pandas vs native csv)")

    for event_id in TARGET_EVENTS:
        pandas_count = int(
            pandas_summary.loc[
                pandas_summary[COL_EVENT_ID] == event_id, "EventCount"
            ].sum()
        )
        match = pandas_count == native_counts[event_id]
        all_ok = all_ok and match
        print(
            f"    Event {event_id}: Pandas={pandas_count} | "
            f"Native={native_counts[event_id]} | Match={match}"
        )

    match = int(valid_rows) == native_valid_total
    all_ok = all_ok and match
    print(
        f"    Total valid rows: Pandas={int(valid_rows)} | "
        f"Native={native_valid_total} | Match={match}"
    )

    # ---- B. Source row comparison -------------------------------
    print("\n[B] Source row comparison (matched by CSV line number)")

    n = len(pandas_filtered_df)
    sample_size = min(5, n)

    if sample_size < 5:
        logging.warning("Fewer than five rows available for row comparison.")

    if sample_size == 0:
        positions = []
    elif sample_size == 1:
        positions = [0]
    else:
        positions = sorted(
            {round(i * (n - 1) / (sample_size - 1)) for i in range(sample_size)}
        )

    for position in positions:
        row = pandas_filtered_df.iloc[position]
        line_no = int(row[COL_LINE])
        native_row = native_target_rows.get(line_no)

        match = (
            native_row is not None
            and int(row[COL_EVENT_ID]) == native_row[COL_EVENT_ID]
            and str(row[COL_USER]).strip() == native_row[COL_USER]
            and row[COL_IP] == native_row[COL_IP]
            and str(row[COL_COMPUTER]).strip() == native_row[COL_COMPUTER]
            and row[COL_TIME].to_pydatetime() == native_row[COL_TIME]
        )
        all_ok = all_ok and match
        print(f"    CSV line {line_no}: Match={match}")

    # ---- C. Review queue re-derived with a deque ----------------
    print("\n[C] Review queue comparison (Pandas two-pointer vs native deque)")

    pair_times = defaultdict(list)

    for line_no in sorted(native_target_rows):
        item = native_target_rows[line_no]
        if item[COL_EVENT_ID] != 4625:
            continue
        user_key = item[COL_USER].lower()
        if user_key in EXCLUDED_USERS:
            continue
        pair_times[(user_key, item[COL_IP])].append(item[COL_TIME])

    delta = timedelta(minutes=window_minutes)
    native_flagged = {}

    for key, times in pair_times.items():
        times.sort()
        window = deque()
        peak = 0

        for moment in times:
            window.append(moment)
            while moment - window[0] > delta:
                window.popleft()
            peak = max(peak, len(window))

        if peak >= threshold:
            native_flagged[key] = peak

    pandas_flagged = {
        (str(r["Observed_Account"]).lower(), r["Observed_Source_IP"]):
            int(r["Raw_Failure_Count_In_Window"])
        for _, r in review_queue_df.iterrows()
    }

    match = native_flagged == pandas_flagged
    all_ok = all_ok and match
    print(
        f"    Flagged pairs: Pandas={len(pandas_flagged)} | "
        f"Native={len(native_flagged)} | Pair and count match={match}"
    )

    print("\nIndependent Verification:", "PASS" if all_ok else "FAIL")

    return all_ok


# ============================================================
# 5. EXPORT REPORTS
# ============================================================

def build_management_summary(
    summary_df,
    review_queue_df,
    filtered_df,
    stats,
    threshold,
    window_minutes,
    verified,
):
    """Create the management summary text (plain text, no markdown)."""

    def count_for(event_id):
        return int(
            summary_df.loc[summary_df[COL_EVENT_ID] == event_id, "EventCount"].sum()
        )

    total_events = int(summary_df["EventCount"].sum())
    first_time = filtered_df[COL_TIME].min()
    last_time = filtered_df[COL_TIME].max()

    top_lines = []
    for _, r in review_queue_df.head(10).iterrows():
        top_lines.append(
            f"  {r['Review_ID']}: account {r['Observed_Account']} from "
            f"{r['Observed_Source_IP']} - {r['Raw_Failure_Count_In_Window']} "
            f"failures between {r['Window_Start']} and {r['Window_End']}"
        )
    if not top_lines:
        top_lines.append("  No account/IP pairs reached the threshold.")

    more = len(review_queue_df) - 10
    if more > 0:
        top_lines.append(f"  ... and {more} more (see {OUTPUT_QUEUE}).")

    return f"""MANAGEMENT SUMMARY: AUTHENTICATION LOG TRIAGE
==================================================

SECTION 1. RAW EVIDENCE (facts counted directly from the log)

- CSV records read: {stats['rows_read']}
- Valid records after validation: {stats['rows_valid']}
- Records dropped (bad timestamp or Event ID): {stats['rows_dropped']}
- Records with missing source IP: {stats['unknown_ip_rows']}
- Records with invalid source IP: {stats['invalid_ip_rows']}
- Authentication events analyzed (4624, 4625, 4634): {total_events}
- Successful logons (4624): {count_for(4624)}
- Failed logons (4625): {count_for(4625)}
- Account logoffs (4634): {count_for(4634)}
- Event time range (UTC): {first_time} to {last_time}
- Independent verification (native csv method): {"PASS" if verified else "FAIL"}

SECTION 2. DETECTION RULE (configurable)

- Failure threshold: {threshold} failed logons
- Rolling time window: {window_minutes} minutes
- Grouping: account (not case sensitive) plus source IP address
- Rule: flag a pair when its failures in any one window reach the threshold

SECTION 3. REVIEW QUEUE RESULT (raw evidence)

- Account/IP pairs flagged for review: {len(review_queue_df)}
{chr(10).join(top_lines)}

SECTION 4. ANALYST INTERPRETATION (judgment, not proof)

- Repeated failures can come from mistyped or expired passwords, cached
  credentials on a device, services or scheduled tasks using an old
  password, shared lab computers, or automated credential testing.
- The log shows what happened, not why. No conclusion about intent is
  made about any account or IP address.
- Flagged items are candidates for human review only.
- Missing or invalid source IP values reduce confidence and need a
  follow-up look.

SECTION 5. RECOMMENDED ANALYST ACTIONS

- Review each flagged account/IP pair and its Evidence_CSV_Lines.
- Confirm who owns each source IP address and workstation.
- Check whether a successful logon (4624) follows the failures.
- Check account lockout records and any service or scheduled-task use.
- Contact the account owner to confirm what they were doing.
- Keep the original logs unchanged for later review.

SECTION 6. OUTPUT FILES

- {OUTPUT_QUEUE}
- {OUTPUT_EVENT_SUMMARY}
- {OUTPUT_SUMMARY}

==================================================
"""


def export_reports(
    summary_df,
    review_queue_df,
    filtered_df,
    stats,
    threshold,
    window_minutes,
    verified,
    output_dir=OUTPUT_DIR,
):
    """Write the review queue, event summary, and management summary."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    sanitize_dataframe(review_queue_df).to_csv(output_dir / OUTPUT_QUEUE, index=False)
    sanitize_dataframe(summary_df).to_csv(output_dir / OUTPUT_EVENT_SUMMARY, index=False)

    text = build_management_summary(
        summary_df,
        review_queue_df,
        filtered_df,
        stats,
        threshold,
        window_minutes,
        verified,
    )

    with open(output_dir / OUTPUT_SUMMARY, "w", encoding="utf-8") as file:
        file.write(text)

    logging.info("Reports exported to: %s", output_dir.resolve())

    return text


# ============================================================
# 6. PIPELINE
# ============================================================

def run_pipeline(input_path, threshold, window_minutes, output_dir):
    """Run load, filter, detect, verify, and export. Returns a result dict."""

    df_clean, stats = load_and_validate_csv(input_path)
    df_filtered, df_summary = filter_and_summarize(df_clean)

    df_queue = detect_repeated_failures(
        df_filtered, threshold=threshold, window_minutes=window_minutes
    )

    print("\nEVENT SUMMARY")
    print(df_summary.to_string(index=False))
    print(f"\nFlagged account/IP pairs: {len(df_queue)}")

    verified = independent_verification(
        input_path,
        df_filtered,
        df_summary,
        df_queue,
        stats["rows_valid"],
        threshold=threshold,
        window_minutes=window_minutes,
    )

    if not verified:
        logging.error("Verification failed. Reports will not be exported.")
        return {"verified": False, "queue": df_queue, "summary": df_summary}

    text = export_reports(
        df_summary,
        df_queue,
        df_filtered,
        stats,
        threshold,
        window_minutes,
        verified,
        output_dir,
    )

    return {
        "verified": True,
        "queue": df_queue,
        "summary": df_summary,
        "stats": stats,
        "text": text,
    }


# ============================================================
# 7. BUILT-IN SELF-TESTS (known-answer test cases)
# ============================================================

def _ts(minutes=0.0, base="2026-01-01 10:00:00"):
    return pd.Timestamp(base, tz="UTC") + pd.Timedelta(minutes=minutes)


def _make_df(rows):
    """rows: list of (timestamp, event_id, user, ip). Builds a test frame."""
    records = []
    for i, (stamp, event_id, user, ip) in enumerate(rows):
        records.append(
            {
                COL_TIME: stamp,
                COL_EVENT_ID: event_id,
                COL_USER: user,
                COL_IP: ip,
                COL_COMPUTER: "TEST-PC",
                COL_LINE: i + 2,
            }
        )
    return pd.DataFrame(records)


def _write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)


def run_self_tests():
    """Run known-answer tests with synthetic data. Exit code 1 on failure."""

    results = []

    def record(name, passed):
        results.append((name, passed))
        print(f"  {'PASS' if passed else 'FAIL'}: {name}")

    print("\nSELF-TESTS")

    # 1. Five failures in ten minutes -> flagged
    df = _make_df([(_ts(m), 4625, "alice", "192.168.1.10") for m in range(5)])
    q = detect_repeated_failures(df, 5, 10)
    record(
        "T1 five failures in 10 min are flagged",
        len(q) == 1 and q.iloc[0]["Raw_Failure_Count_In_Window"] == 5,
    )

    # 2. Four failures -> not flagged
    df = _make_df([(_ts(m), 4625, "bob", "192.168.1.20") for m in range(4)])
    record("T2 four failures are not flagged", detect_repeated_failures(df, 5, 10).empty)

    # 3. Five failures spread 12 minutes apart -> not flagged
    df = _make_df([(_ts(m * 12), 4625, "charlie", "192.168.1.30") for m in range(5)])
    record("T3 failures spread past the window are not flagged", detect_repeated_failures(df, 5, 10).empty)

    # 4. Same account, five different IPs -> not flagged
    df = _make_df([(_ts(m), 4625, "dave", f"192.168.1.{40 + m}") for m in range(5)])
    record("T4 different source IPs are not combined", detect_repeated_failures(df, 5, 10).empty)

    # 5. Successful logons never flagged
    df = _make_df([(_ts(m), 4624, "eve", "192.168.1.50") for m in range(5)])
    record("T5 successful logons are not flagged", detect_repeated_failures(df, 5, 10).empty)

    # 6. Placeholder account skipped
    df = _make_df([(_ts(m), 4625, "ANONYMOUS LOGON", "192.168.1.60") for m in range(5)])
    record("T6 placeholder usernames are skipped", detect_repeated_failures(df, 5, 10).empty)

    # 7. Window boundary: exactly 10 minutes counts, 10 minutes 1 second does not
    inside = _make_df([(_ts(m), 4625, "frank", "10.0.0.1") for m in (0, 2.5, 5, 7.5, 10)])
    outside = _make_df([(_ts(m), 4625, "frank", "10.0.0.1") for m in (0, 2.5, 5, 7.5, 10 + 1 / 60)])
    record(
        "T7 window boundary is inclusive at exactly 10 minutes",
        len(detect_repeated_failures(inside, 5, 10)) == 1
        and detect_repeated_failures(outside, 5, 10).empty,
    )

    # 8. Account names are not case sensitive
    df = _make_df(
        [(_ts(0), 4625, "Gina", "10.0.0.2"), (_ts(1), 4625, "gina", "10.0.0.2"),
         (_ts(2), 4625, "GINA", "10.0.0.2"), (_ts(3), 4625, "Gina", "10.0.0.2"),
         (_ts(4), 4625, "gina", "10.0.0.2")]
    )
    record("T8 account names are compared case-insensitively", len(detect_repeated_failures(df, 5, 10)) == 1)

    # 9. Configurable threshold
    df = _make_df([(_ts(m), 4625, "bob", "192.168.1.20") for m in range(4)])
    record(
        "T9 configurable threshold (4 failures flagged at threshold 4)",
        len(detect_repeated_failures(df, 4, 10)) == 1,
    )

    # 10. Peak window count and priority
    df = _make_df([(_ts(m), 4625, "henry", "10.0.0.3") for m in range(7)])
    q = detect_repeated_failures(df, 5, 10)
    df10 = _make_df([(_ts(m * 0.5), 4625, "ivy", "10.0.0.4") for m in range(10)])
    q10 = detect_repeated_failures(df10, 5, 10)
    record(
        "T10 peak count reported and priority follows count",
        q.iloc[0]["Raw_Failure_Count_In_Window"] == 7
        and q.iloc[0]["Triage_Priority"] == "Medium"
        and q10.iloc[0]["Triage_Priority"] == "High",
    )

    # 11. Invalid parameters rejected
    errors = 0
    for bad_threshold, bad_window in ((1, 10), (5, 0), (5, -3)):
        try:
            detect_repeated_failures(_make_df([(_ts(0), 4625, "x", "10.0.0.5")]), bad_threshold, bad_window)
        except ValueError:
            errors += 1
    record("T11 invalid threshold or window raises ValueError", errors == 3)

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        # 12. Validation: aliased columns, bad timestamp, bad event ID, IP cleanup
        bad_csv = tmp / "bad.csv"
        _write_csv(
            bad_csv,
            ["TimeCreated", "EventID", "TargetUserName", "IpAddress"],
            [
                ["2026-01-01 10:00:00", "4625", "ann", "10.0.0.9"],
                ["not-a-date", "4625", "ann", "10.0.0.9"],
                ["2026-01-01 10:01:00", "abc", "ann", "10.0.0.9"],
                ["2026-01-01 10:02:00", "4625", " ann ", "999.1.1.1"],
                ["2026-01-01 10:03:00", "4625", "ann", ""],
                ["2026-01-01 10:04:00", "4625.5", "ann", "10.0.0.9"],
            ],
        )
        cleaned, stats = load_and_validate_csv(bad_csv)
        record(
            "T12 validation drops bad rows, renames columns, cleans IPs",
            stats["rows_read"] == 6
            and stats["rows_valid"] == 3
            and stats["rows_dropped"] == 3
            and stats["invalid_ip_rows"] == 1
            and stats["unknown_ip_rows"] == 1
            and cleaned[COL_USER].iloc[1] == "ann",
        )

        # 13. Missing required column raises an error
        missing_csv = tmp / "missing.csv"
        _write_csv(missing_csv, ["Timestamp", "EventID"], [["2026-01-01 10:00:00", "4625"]])
        try:
            load_and_validate_csv(missing_csv)
            raised = False
        except ValueError:
            raised = True
        record("T13 missing required columns raise ValueError", raised)

        # 14. Missing file raises an error
        try:
            load_and_validate_csv(tmp / "nope.csv")
            raised = False
        except FileNotFoundError:
            raised = True
        record("T14 missing file raises FileNotFoundError", raised)

        # 15. End to end with verification and report wording
        good_csv = tmp / "good.csv"
        rows = []
        for m in range(6):
            rows.append([f"2026-01-01 10:0{m}:00", "4625", "alice", "192.0.2.1", "PC-1"])
        for m in range(3):
            rows.append([f"2026-01-01 11:0{m}:00", "4625", "bob", "192.0.2.2", "PC-2"])
        rows.append(["2026-01-01 12:00:00", "4624", "alice", "192.0.2.1", "PC-1"])
        rows.append(["2026-01-01 12:30:00", "4634", "alice", "192.0.2.1", "PC-1"])
        rows.append(["2026-01-01 13:00:00", "4625", "=cmd|calc", "192.0.2.3", "PC-3"])
        _write_csv(good_csv, ["Timestamp", "EventID", "Account", "SourceIP", "Computer"], rows)

        out_dir = tmp / "out"
        result = run_pipeline(good_csv, 5, 10, out_dir)

        summary_text = (out_dir / OUTPUT_SUMMARY).read_text(encoding="utf-8") if result["verified"] else ""
        record(
            "T15 end-to-end run verifies and flags exactly one pair",
            result["verified"] and len(result["queue"]) == 1
            and result["queue"].iloc[0]["Observed_Account"] == "alice",
        )

        record(
            "T16 reports never use accusatory or intent words",
            bool(summary_text)
            and not any(w in summary_text.lower() for w in FORBIDDEN_WORDS)
            and not any(
                w in str(v).lower()
                for v in result["queue"]["Analyst_Interpretation"]
                for w in FORBIDDEN_WORDS
            ),
        )

        # 17. CSV formula injection is neutralized in exports
        injected = pd.DataFrame({"Observed_Account": ["=cmd|calc", "+1", "-2", "@sum", "safe"]})
        safe = sanitize_dataframe(injected)["Observed_Account"].tolist()
        record(
            "T17 spreadsheet formula injection is neutralized",
            safe == ["'=cmd|calc", "'+1", "'-2", "'@sum", "safe"],
        )

        # 18. Negative test: verification must FAIL if Pandas results are wrong
        df_clean, st = load_and_validate_csv(good_csv)
        df_f, df_s = filter_and_summarize(df_clean)
        q = detect_repeated_failures(df_f, 5, 10)
        tampered = df_f.iloc[:-1].copy()
        tampered_summary = df_s.copy()
        tampered_summary.loc[tampered_summary[COL_EVENT_ID] == 4625, "EventCount"] -= 1
        print("  (the next block is an intentional tamper test; FAIL lines inside it are expected)")
        tamper_ok = independent_verification(
            good_csv, tampered, tampered_summary, q, st["rows_valid"] - 1, 5, 10
        )
        record("T18 verification detects tampered Pandas results", tamper_ok is False)

    failed = [name for name, ok in results if not ok]

    print(f"\nSELF-TEST RESULT: {len(results) - len(failed)} of {len(results)} passed")

    if failed:
        print("FAILED TESTS:", "; ".join(failed))
        sys.exit(1)

    print("ALL SELF-TESTS PASSED")


# ============================================================
# 8. MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="Failed Logon Detection and Account Triage"
    )
    parser.add_argument("--input", default=INPUT_CSV, help="Path to the event log CSV file.")
    parser.add_argument("--output-dir", default=OUTPUT_DIR, help="Folder for the report files.")
    parser.add_argument("--threshold", type=int, default=FAILURE_THRESHOLD,
                        help="Failed logons needed to trigger review.")
    parser.add_argument("--window", type=int, default=TIME_WINDOW_MINUTES,
                        help="Rolling time window in minutes.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in known-answer tests.")

    args = parser.parse_args()

    if args.self_test:
        run_self_tests()
        return

    try:
        result = run_pipeline(args.input, args.threshold, args.window, args.output_dir)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        logging.error("%s", exc)
        sys.exit(2)

    if not result["verified"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
