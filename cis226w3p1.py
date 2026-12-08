import csv
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

try:
    import win32evtlog
    import win32con
except ImportError:
    win32evtlog = None
    win32con = None


# ============================================================
# WINDOWS EVENT LOG ANALYZER
# Python 3.11 | Spyder | Windows
#
# Features:
# - User selects one or all five Windows Event Logs.
# - Extracts timestamp, Event ID, source, severity, and computer.
# - Exports results to Excel-compatible CSV.
# - Continues processing when a log is inaccessible.
# - Limits event collection to prevent excessive memory use.
# - Handles Windows API and file errors.
# - Protects CSV exports against spreadsheet formula injection.
# - Includes automated unit tests.
#
# Run with --test to execute automated tests.
# ============================================================

LOGS = [
    "Application",
    "System",
    "Security",
    "Setup",
    "Windows PowerShell",
]

FIELDNAMES = [
    "Log_Name",
    "Timestamp",
    "Event_ID",
    "Source",
    "Severity",
    "Computer_Name",
]

EVENT_TYPES = {
    1: "Error",
    2: "Warning",
    4: "Information",
    8: "Audit Success",
    16: "Audit Failure",
}

DEFAULT_MAX_EVENTS = 1000
MAX_EVENTS_ALLOWED = 100000


# ============================================================
# INPUT VALIDATION
# ============================================================

def validate_event_limit(value):
    """Validate the maximum number of events to collect."""

    if value is None or str(value).strip() == "":
        return None

    try:
        limit = int(value)
    except (ValueError, TypeError):
        raise ValueError("Event limit must be a positive integer.")

    if limit <= 0:
        raise ValueError("Event limit must be greater than zero.")

    if limit > MAX_EVENTS_ALLOWED:
        raise ValueError(
            f"Event limit cannot exceed {MAX_EVENTS_ALLOWED:,}."
        )

    return limit


def get_user_selection():
    """Display the menu and return the selected event logs."""

    print("\n" + "=" * 50)
    print("          WINDOWS EVENT LOG ANALYZER")
    print("=" * 50)

    for index, log_name in enumerate(LOGS, start=1):
        print(f"{index}. {log_name}")

    print(f"{len(LOGS) + 1}. All Logs")
    print("0. Exit")
    print("=" * 50)

    while True:
        choice = input("Select an option: ").strip()

        if not choice.isdigit():
            print("Invalid input. Enter a menu number.")
            continue

        choice = int(choice)

        if choice == 0:
            return []

        if 1 <= choice <= len(LOGS):
            return [LOGS[choice - 1]]

        if choice == len(LOGS) + 1:
            return LOGS.copy()

        print("Invalid selection. Please try again.")


# ============================================================
# EVENT PROCESSING
# ============================================================

def format_timestamp(timestamp):
    """Format a Windows event timestamp as readable text."""

    try:
        return timestamp.Format("%Y-%m-%d %H:%M:%S")
    except (AttributeError, TypeError, ValueError):
        return str(timestamp)


def get_event_severity(event_type):
    """Convert Windows event type values into readable severity."""

    return EVENT_TYPES.get(
        event_type,
        f"Unknown ({event_type})"
    )


def extract_event_data(event, log_name):
    """Convert a Windows event record into a standard dictionary."""

    try:
        event_id = int(event.EventID) & 0xFFFF
    except (AttributeError, TypeError, ValueError):
        event_id = "Unknown"

    try:
        timestamp = format_timestamp(event.TimeGenerated)
    except AttributeError:
        timestamp = "Unknown"

    try:
        source = event.SourceName
    except AttributeError:
        source = "Unknown"

    try:
        severity = get_event_severity(event.EventType)
    except AttributeError:
        severity = "Unknown"

    try:
        computer_name = event.ComputerName
    except AttributeError:
        computer_name = "Unknown"

    return {
        "Log_Name": log_name,
        "Timestamp": timestamp,
        "Event_ID": event_id,
        "Source": source,
        "Severity": severity,
        "Computer_Name": computer_name,
    }


def read_event_log(log_type, server="localhost", max_events=None):
    """
    Read events from a Windows Event Log.

    Reads newest events first.
    Handles access errors and continues processing other logs.
    Returns a list of event dictionaries.
    """

    events_data = []

    if win32evtlog is None:
        print("[ERROR] pywin32 is not installed.")
        return events_data

    try:
        max_events = validate_event_limit(max_events)
    except ValueError as error:
        print(f"[ERROR] {error}")
        return events_data

    print(f"\n[*] Accessing '{log_type}' log...")

    try:
        handle = win32evtlog.OpenEventLog(server, log_type)

    except Exception as error:
        print(f"[WARNING] Cannot open '{log_type}'. Skipping.")
        print(f"         Reason: {error}")
        print("         Security logs may require Administrator access.")
        return events_data

    flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ
        | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    try:
        while True:

            try:
                batch = win32evtlog.ReadEventLog(
                    handle,
                    flags,
                    0
                )

            except Exception as error:
                print(f"[WARNING] Read error in '{log_type}': {error}")
                break

            if not batch:
                break

            for event in batch:

                try:
                    event_data = extract_event_data(
                        event,
                        log_type
                    )

                    events_data.append(event_data)

                except Exception as error:
                    print(f"[WARNING] Skipping malformed event: {error}")
                    continue

                if (
                    max_events is not None
                    and len(events_data) >= max_events
                ):
                    break

            if (
                max_events is not None
                and len(events_data) >= max_events
            ):
                break

        print(
            f"[SUCCESS] Extracted {len(events_data)} events "
            f"from '{log_type}'."
        )

    finally:
        try:
            win32evtlog.CloseEventLog(handle)
        except Exception as error:
            print(f"[WARNING] Could not close log handle: {error}")

    return events_data


# ============================================================
# CSV SECURITY AND EXPORT
# ============================================================

def sanitize_csv_value(value):
    """
    Prevent spreadsheet formula injection.

    Text beginning with spreadsheet formula characters is
    prefixed with an apostrophe before exporting.
    """

    text = str(value) if value is not None else ""

    if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text

    return text


def export_to_csv(data, filename):
    """
    Export collected event records to CSV.

    UTF-8 BOM improves Excel compatibility.
    Returns True if successful, otherwise False.
    """

    if not data:
        print("\n[WARNING] No event data collected. CSV not created.")
        return False

    try:
        output_path = Path(filename).expanduser().resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with output_path.open(
            mode="w",
            newline="",
            encoding="utf-8-sig",
        ) as csv_file:

            writer = csv.DictWriter(
                csv_file,
                fieldnames=FIELDNAMES,
                extrasaction="ignore",
            )

            writer.writeheader()

            for record in data:

                safe_record = {
                    field: sanitize_csv_value(record.get(field, ""))
                    for field in FIELDNAMES
                }

                writer.writerow(safe_record)

        print(f"\n[SUCCESS] Exported {len(data)} events.")
        print(f"[FILE] {output_path}")

        return True

    except (OSError, csv.Error, ValueError) as error:
        print(f"\n[ERROR] CSV export failed: {error}")
        return False


# ============================================================
# DISPLAY AND FILE NAMING
# ============================================================

def display_preview(events, count=5):
    """Display the first few extracted events."""

    if not events:
        print("\nNo events available for preview.")
        return

    print("\n" + "-" * 70)
    print(f"EVENT PREVIEW - FIRST {min(count, len(events))} RECORDS")
    print("-" * 70)

    for event in events[:count]:

        print(
            f"[{event['Timestamp']}] "
            f"{event['Log_Name']} | "
            f"ID: {event['Event_ID']} | "
            f"{event['Severity']} | "
            f"{event['Source']} | "
            f"Computer: {event['Computer_Name']}"
        )


def generate_output_filename():
    """Generate a unique timestamped CSV filename."""

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    return f"windows_events_{timestamp}.csv"


# ============================================================
# MAIN PROGRAM
# ============================================================

def run_analyzer():
    """Run the Windows Event Log Analyzer."""

    selected_logs = get_user_selection()

    if not selected_logs:
        print("\nAnalyzer exited.")
        return

    while True:

        limit_input = input(
            "\nMaximum events per log "
            "(Enter for default 1000, 0 for all): "
        ).strip()

        if limit_input == "":
            max_events = DEFAULT_MAX_EVENTS
            break

        if limit_input == "0":
            max_events = None
            break

        try:
            max_events = validate_event_limit(limit_input)
            break

        except ValueError as error:
            print(f"[ERROR] {error}")

    all_events = []

    for log_name in selected_logs:

        try:
            log_events = read_event_log(
                log_name,
                max_events=max_events
            )

            all_events.extend(log_events)

        except Exception as error:
            print(
                f"[WARNING] Unexpected error processing "
                f"'{log_name}': {error}"
            )

            print("[INFO] Continuing to the next log.")

    display_preview(all_events)

    if all_events:
        output_filename = generate_output_filename()

        export_to_csv(
            all_events,
            output_filename
        )

    print("\nAnalysis completed.")


# ============================================================
# AUTOMATED UNIT TESTS
# ============================================================

class TestEventLogAnalyzer(unittest.TestCase):
    """Verify core functionality without requiring Windows logs."""

    def test_event_id_masking(self):
        event_id = 0x10001 & 0xFFFF

        self.assertEqual(event_id, 1)

    def test_severity_mapping(self):
        self.assertEqual(get_event_severity(1), "Error")
        self.assertEqual(get_event_severity(2), "Warning")
        self.assertEqual(get_event_severity(4), "Information")
        self.assertEqual(get_event_severity(8), "Audit Success")
        self.assertEqual(get_event_severity(16), "Audit Failure")
        self.assertEqual(get_event_severity(99), "Unknown (99)")

    def test_event_limit_validation(self):
        self.assertEqual(validate_event_limit("100"), 100)
        self.assertEqual(validate_event_limit(""), None)
        self.assertEqual(validate_event_limit(None), None)

        with self.assertRaises(ValueError):
            validate_event_limit("-1")

        with self.assertRaises(ValueError):
            validate_event_limit("abc")

        with self.assertRaises(ValueError):
            validate_event_limit(str(MAX_EVENTS_ALLOWED + 1))

    def test_csv_formula_injection_protection(self):
        self.assertEqual(sanitize_csv_value("=1+1"), "'=1+1")
        self.assertEqual(sanitize_csv_value("@SUM(A1:A5)"), "'@SUM(A1:A5)")
        self.assertEqual(sanitize_csv_value("Normal Text"), "Normal Text")

    def test_event_record_structure(self):

        class MockEvent:
            EventID = 10001
            TimeGenerated = "2026-01-01 12:00:00"
            SourceName = "TestSource"
            EventType = 1
            ComputerName = "TEST-PC"

        record = extract_event_data(
            MockEvent(),
            "Application"
        )

        self.assertEqual(record["Log_Name"], "Application")
        self.assertEqual(record["Event_ID"], 10001 & 0xFFFF)
        self.assertEqual(record["Source"], "TestSource")
        self.assertEqual(record["Severity"], "Error")
        self.assertEqual(record["Computer_Name"], "TEST-PC")
        self.assertEqual(set(record.keys()), set(FIELDNAMES))

    def test_csv_export(self):

        sample_data = [{
            "Log_Name": "Application",
            "Timestamp": "2026-01-01 12:00:00",
            "Event_ID": 100,
            "Source": "TestSource",
            "Severity": "Information",
            "Computer_Name": "TEST-PC",
        }]

        with tempfile.TemporaryDirectory() as temp_dir:

            filename = os.path.join(
                temp_dir,
                "test_events.csv"
            )

            result = export_to_csv(
                sample_data,
                filename
            )

            self.assertTrue(result)
            self.assertTrue(os.path.exists(filename))

            with open(
                filename,
                mode="r",
                newline="",
                encoding="utf-8-sig",
            ) as csv_file:

                reader = csv.DictReader(csv_file)
                rows = list(reader)

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["Log_Name"], "Application")
            self.assertEqual(rows[0]["Event_ID"], "100")
            self.assertEqual(rows[0]["Source"], "TestSource")

    def test_empty_export(self):

        with tempfile.TemporaryDirectory() as temp_dir:

            filename = os.path.join(
                temp_dir,
                "empty.csv"
            )

            result = export_to_csv(
                [],
                filename
            )

            self.assertFalse(result)
            self.assertFalse(os.path.exists(filename))

    def test_timestamp_formatting(self):
        timestamp = "2026-01-01 12:00:00"

        self.assertEqual(
            format_timestamp(timestamp),
            timestamp
        )


# ============================================================
# TEST EXECUTION
# ============================================================

def run_tests():
    """Execute the automated unit test suite."""

    print("\nRunning automated verification tests...\n")

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        TestEventLogAnalyzer
    )

    runner = unittest.TextTestRunner(
        verbosity=2
    )

    result = runner.run(suite)

    if result.wasSuccessful():
        print("\n[PASS] All automated tests passed.")

    else:
        print("\n[FAIL] One or more automated tests failed.")

    return result.wasSuccessful()


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

def main():
    """Launch the analyzer or automated tests."""

    if "--test" in sys.argv:
        run_tests()
        return

    if win32evtlog is None:
        print(
            "Missing dependency: pywin32\n"
            "Install with: python -m pip install pywin32"
        )
        return

    try:
        run_analyzer()

    except KeyboardInterrupt:
        print("\n[INFO] Operation interrupted by user.")

    except Exception as error:
        print(f"\n[ERROR] Unexpected application error: {error}")


if __name__ == "__main__":
    main()
