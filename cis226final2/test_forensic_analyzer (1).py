"""Unit tests for forensic_analyzer.py. Run: python -m unittest -v test_forensic_analyzer"""
import csv
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

import forensic_analyzer as fa


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.baseline = self.root / "baseline.csv"
        self.report = self.root / "reports" / "report.csv"
        self.summary = self.root / "reports" / "summary.txt"

    def tearDown(self):
        self.tmp.cleanup()

    def make_baseline(self, rows, header=("relative_path", "sha256")):
        with self.baseline.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(header)
            writer.writerows(rows)

    def write(self, rel, data):
        path = self.evidence / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def run_quiet(self, **kwargs):
        return fa.run_investigation(self.baseline, self.evidence, self.report,
                                    self.summary, quiet=True, **kwargs)

    def read_report(self):
        with self.report.open(newline="", encoding="utf-8") as f:
            return list(csv.DictReader(f))

    def classes(self):
        return {r["relative_path"]: r["classification"] for r in self.read_report()}


class ClassificationTests(Base):
    def test_all_four_classifications(self):
        self.write("same.txt", b"same")
        self.write("changed.txt", b"current")
        self.write("nested/added.txt", b"new")
        self.make_baseline([["same.txt", digest(b"same")],
                            ["changed.txt", digest(b"original")],
                            ["gone.txt", digest(b"gone")]])
        self.assertEqual(self.run_quiet(), 0)
        self.assertEqual(self.classes(), {
            "same.txt": "UNCHANGED", "changed.txt": "MODIFIED",
            "gone.txt": "MISSING", "nested/added.txt": "NEW"})

    def test_deeply_nested_files_found(self):
        self.write("a/b/c/d/deep.txt", b"deep")
        self.make_baseline([["a/b/c/d/deep.txt", digest(b"deep")]])
        self.run_quiet()
        self.assertEqual(self.classes(), {"a/b/c/d/deep.txt": "UNCHANGED"})

    def test_report_fields_for_each_class(self):
        self.write("same.txt", b"same")
        self.write("new.txt", b"new!")
        self.make_baseline([["same.txt", digest(b"same")], ["gone.txt", digest(b"g")]])
        self.run_quiet()
        rows = {r["relative_path"]: r for r in self.read_report()}
        self.assertEqual(list(rows["same.txt"].keys()), fa.CSV_FIELDS)
        self.assertEqual(rows["same.txt"]["file_size_bytes"], "4")
        self.assertEqual(rows["gone.txt"]["current_hash"], "N/A")
        self.assertEqual(rows["gone.txt"]["file_size_bytes"], "N/A")
        self.assertEqual(rows["new.txt"]["original_hash"], "N/A")
        self.assertEqual(rows["new.txt"]["current_hash"], digest(b"new!"))

    def test_uppercase_baseline_hash_accepted(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a").upper()]])
        self.run_quiet()
        self.assertEqual(self.classes(), {"a.txt": "UNCHANGED"})

    def test_rename_detected_as_hint_only(self):
        self.write("moved/new_name.txt", b"payload")
        self.make_baseline([["old_name.txt", digest(b"payload")]])
        self.run_quiet()
        rows = {r["relative_path"]: r for r in self.read_report()}
        self.assertEqual(rows["old_name.txt"]["classification"], "MISSING")
        self.assertEqual(rows["moved/new_name.txt"]["classification"], "NEW")
        self.assertIn("possible rename", rows["moved/new_name.txt"]["notes"])
        self.assertIn("possible rename", rows["old_name.txt"]["notes"])

    def test_case_only_difference_noted(self):
        self.write("Report.TXT", b"x")
        self.make_baseline([["report.txt", digest(b"x")]])
        self.run_quiet()
        rows = {r["relative_path"]: r for r in self.read_report()}
        self.assertIn("letter case", rows["Report.TXT"]["notes"])

    def test_evidence_prefix_in_baseline_accepted(self):
        self.write("folder/f.txt", b"f")
        self.make_baseline([["evidence/folder/f.txt", digest(b"f")]])
        self.run_quiet()
        self.assertEqual(self.classes(), {"folder/f.txt": "UNCHANGED"})


class BaselineTests(Base):
    def test_bad_hash_rejected(self):
        self.make_baseline([["bad.txt", "123"]])
        with self.assertRaises(fa.ForensicError):
            fa.load_baseline(self.baseline)

    def test_duplicate_path_rejected(self):
        self.make_baseline([["a.txt", digest(b"a")], ["a.txt", digest(b"a")]])
        with self.assertRaises(fa.ForensicError):
            fa.load_baseline(self.baseline)

    def test_path_traversal_rejected(self):
        self.make_baseline([["../outside.txt", digest(b"x")]])
        with self.assertRaises(fa.ForensicError):
            fa.load_baseline(self.baseline)

    def test_backslash_traversal_rejected(self):
        self.make_baseline([[r"..\outside.txt", digest(b"x")]])
        with self.assertRaises(fa.ForensicError):
            fa.load_baseline(self.baseline)

    def test_absolute_paths_rejected(self):
        for bad in ("/etc/passwd", "C:/Windows/x.txt", r"C:\Windows\x.txt"):
            with self.subTest(path=bad):
                with self.assertRaises(fa.ForensicError):
                    fa.normalize_relative_path(bad)

    def test_single_backslash_path_normalized(self):
        """Regression: Windows-style single backslashes must become '/'."""
        self.make_baseline([["evidence\\folder\\file.txt", digest(b"x")]])
        self.assertIn("folder/file.txt", fa.load_baseline(self.baseline))

    def test_empty_baseline_rejected(self):
        self.make_baseline([])
        with self.assertRaises(fa.ForensicError):
            fa.load_baseline(self.baseline)

    def test_missing_columns_rejected(self):
        self.make_baseline([["a", "b"]], header=("foo", "bar"))
        with self.assertRaises(fa.ForensicError):
            fa.load_baseline(self.baseline)

    def test_alternate_header_names_and_bom(self):
        self.baseline.write_bytes(
            b"\xef\xbb\xbfPath,Original_Hash,Extra\r\n" +
            f"a.txt,{digest(b'a')},ignored\r\n".encode())
        self.assertIn("a.txt", fa.load_baseline(self.baseline))

    def test_non_utf8_baseline_reported_cleanly(self):
        self.baseline.write_bytes(b"relative_path,sha256\n\xff\xfe\x00bad,zz\n")
        with self.assertRaises(fa.ForensicError):
            fa.load_baseline(self.baseline)

    def test_error_names_csv_line(self):
        self.make_baseline([["ok.txt", digest(b"a")], ["bad.txt", "zzz"]])
        with self.assertRaisesRegex(fa.ForensicError, "line 3"):
            fa.load_baseline(self.baseline)


class HashingTests(Base):
    def test_known_vectors(self):
        empty = self.write("empty.bin", b"")
        abc = self.write("abc.bin", b"abc")
        self.assertEqual(fa.calculate_sha256(empty), digest(b""))
        self.assertEqual(fa.calculate_sha256(abc), digest(b"abc"))

    def test_multi_chunk_file(self):
        data = os.urandom(fa.CHUNK_SIZE * 2 + 12345)
        path = self.write("big.bin", data)
        self.assertEqual(fa.calculate_sha256(path), digest(data))

    def test_threaded_and_sequential_results_match(self):
        for i in range(25):
            self.write(f"d{i % 3}/f{i}.txt", f"file {i}".encode())
        one = fa.get_evidence_snapshot(self.evidence, workers=1)
        many = fa.get_evidence_snapshot(self.evidence, workers=8)
        self.assertEqual(one, many)


class PreservationTests(Base):
    def snapshot_files(self):
        return {str(p.relative_to(self.evidence)): (p.read_bytes(), p.stat().st_mtime_ns)
                for p in self.evidence.rglob("*") if p.is_file()}

    def test_evidence_not_modified(self):
        self.write("preserve.txt", b"evidence")
        self.write("sub/other.txt", b"more")
        before = self.snapshot_files()
        self.make_baseline([["preserve.txt", digest(b"evidence")]])
        self.assertEqual(self.run_quiet(), 0)
        self.assertEqual(self.snapshot_files(), before)

    def test_nothing_written_into_evidence(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")]])
        self.run_quiet()
        self.assertEqual([p.name for p in self.evidence.iterdir()], ["a.txt"])

    def test_baseline_not_modified(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")]])
        before = self.baseline.read_bytes()
        self.run_quiet()
        self.assertEqual(self.baseline.read_bytes(), before)

    def test_integrity_detects_hash_change(self):
        before = {"x": {"current_hash": "a", "file_size": 1, "mtime_ns": 1, "ctime_ns": 1}}
        after = {"x": {"current_hash": "b", "file_size": 1, "mtime_ns": 1, "ctime_ns": 1}}
        self.assertFalse(fa.verify_evidence_integrity(before, after))

    def test_integrity_detects_added_and_removed(self):
        entry = {"current_hash": "a", "file_size": 1, "mtime_ns": 1, "ctime_ns": 1}
        self.assertFalse(fa.verify_evidence_integrity({"x": entry}, {}))
        self.assertFalse(fa.verify_evidence_integrity({}, {"x": entry}))
        self.assertTrue(fa.verify_evidence_integrity({"x": entry}, {"x": dict(entry)}))

    def test_integrity_detects_timestamp_change(self):
        a = {"current_hash": "a", "file_size": 1, "mtime_ns": 1, "ctime_ns": 1}
        b = dict(a, mtime_ns=2)
        diffs = fa.find_integrity_differences({"x": a}, {"x": b})
        self.assertEqual(len(diffs), 1)
        self.assertIn("mtime_ns", diffs[0])

    def test_outputs_inside_evidence_rejected(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")]])
        with self.assertRaises(fa.ForensicError):
            fa.run_investigation(self.baseline, self.evidence,
                                 self.evidence / "r.csv", self.summary, quiet=True)
        with self.assertRaises(fa.ForensicError):
            fa.run_investigation(self.baseline, self.evidence,
                                 self.report, self.evidence / "s.txt", quiet=True)

    def test_report_cannot_overwrite_baseline(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")]])
        with self.assertRaises(fa.ForensicError):
            fa.run_investigation(self.baseline, self.evidence,
                                 self.baseline, self.summary, quiet=True)

    def test_baseline_inside_evidence_rejected(self):
        self.write("a.txt", b"a")
        inside = self.evidence / "baseline.csv"
        inside.write_text(f"relative_path,sha256\na.txt,{digest(b'a')}\n")
        with self.assertRaises(fa.ForensicError):
            fa.run_investigation(inside, self.evidence, self.report, self.summary, quiet=True)


class FailurePathTests(Base):
    def test_tampering_during_run_is_detected(self):
        """If evidence changes between the two scans, exit code 2 and a clear message."""
        target = self.write("a.txt", b"original")
        self.make_baseline([["a.txt", digest(b"original")]])
        real = fa.get_evidence_snapshot
        calls = {"n": 0}

        def tampering_snapshot(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:               # between the pre-scan and post-scan
                target.write_bytes(b"tampered!")
            return real(*args, **kwargs)

        fa.get_evidence_snapshot = tampering_snapshot
        try:
            rc = self.run_quiet()
        finally:
            fa.get_evidence_snapshot = real
        self.assertEqual(rc, 2)
        text = self.summary.read_text(encoding="utf-8")
        self.assertIn("Evidence integrity           : FAILED", text)
        self.assertIn("a.txt: changed", text)

    def test_baseline_change_during_run_is_detected(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")]])
        real = fa.write_csv_report

        def tampering_writer(path, results):
            real(path, results)
            with self.baseline.open("a", encoding="utf-8") as f:
                f.write("\n")

        fa.write_csv_report = tampering_writer
        try:
            rc = self.run_quiet()
        finally:
            fa.write_csv_report = real
        self.assertEqual(rc, 2)
        self.assertIn("Baseline file integrity      : FAILED",
                      self.summary.read_text(encoding="utf-8"))


class OutputTests(Base):
    def test_summary_has_real_newlines(self):
        """Regression: output once contained literal backslash-n text."""
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")]])
        self.run_quiet()
        text = self.summary.read_text(encoding="utf-8")
        self.assertNotIn("\\n", text)
        self.assertGreater(text.count("\n"), 15)
        self.assertIn("TOTAL FORENSIC FINDINGS      : 0", text)
        self.assertIn("Evidence integrity           : PASSED", text)

    def test_summary_lists_full_hashes_of_findings(self):
        self.write("changed.txt", b"now")
        self.make_baseline([["changed.txt", digest(b"before")]])
        self.run_quiet()
        text = self.summary.read_text(encoding="utf-8")
        self.assertIn(digest(b"before"), text)
        self.assertIn(digest(b"now"), text)
        self.assertIn("does NOT", text)   # intent disclaimer present

    def test_formula_injection_neutralized_in_csv(self):
        self.write("=HYPERLINK(1).txt", b"x")
        self.make_baseline([["other.txt", digest(b"y")]])
        self.run_quiet()
        names = [r["filename"] for r in self.read_report()]
        self.assertIn("'=HYPERLINK(1).txt", names)

    def test_control_characters_escaped_for_display(self):
        self.assertNotIn("\x1b", fa.safe_text("evil\x1b[31mname\n.txt"))
        self.assertNotIn("\n", fa.safe_text("a\nb"))

    def test_table_lists_every_file(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")], ["gone.txt", digest(b"g")]])
        self.run_quiet()
        results, _ = fa.classify_files(fa.load_baseline(self.baseline),
                                       fa.get_evidence_snapshot(self.evidence))
        table = fa.format_table(results)
        self.assertIn("a.txt", table)
        self.assertIn("gone.txt", table)
        self.assertEqual(len(table.splitlines()), 4)  # header, rule, 2 rows

    def test_no_temp_files_left_behind(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")]])
        self.run_quiet()
        self.assertEqual(sorted(p.name for p in self.report.parent.iterdir()),
                         ["report.csv", "summary.txt"])

    def test_cli_main_returns_zero(self):
        self.write("a.txt", b"a")
        self.make_baseline([["a.txt", digest(b"a")]])
        rc = fa.main(["--baseline", str(self.baseline), "--evidence", str(self.evidence),
                      "--report", str(self.report), "--summary", str(self.summary),
                      "--quiet"])
        self.assertEqual(rc, 0)

    def test_cli_reports_errors_with_code_one(self):
        rc = fa.main(["--baseline", str(self.root / "nope.csv"),
                      "--evidence", str(self.evidence),
                      "--report", str(self.report), "--summary", str(self.summary)])
        self.assertEqual(rc, 1)


@unittest.skipIf(os.name == "nt", "symlink tests need POSIX")
class EdgeCaseTests(Base):
    def test_symlink_is_skipped_with_warning_not_followed(self):
        self.write("real.txt", b"real")
        outside = self.root / "outside.txt"
        outside.write_bytes(b"outside")
        os.symlink(outside, self.evidence / "link.txt")
        self.make_baseline([["real.txt", digest(b"real")]])
        self.assertEqual(self.run_quiet(), 0)
        self.assertEqual(self.classes(), {"real.txt": "UNCHANGED"})
        self.assertIn("Symlink skipped", self.summary.read_text(encoding="utf-8"))

    def test_directory_symlink_not_followed(self):
        self.write("real.txt", b"real")
        other = self.root / "otherdir"
        other.mkdir()
        (other / "secret.txt").write_bytes(b"s")
        os.symlink(other, self.evidence / "linkdir")
        self.make_baseline([["real.txt", digest(b"real")]])
        self.run_quiet()
        self.assertEqual(self.classes(), {"real.txt": "UNCHANGED"})

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0,
                     "root bypasses file permissions")
    def test_unreadable_file_reported_not_crash(self):
        locked = self.write("locked.txt", b"secret")
        self.write("ok.txt", b"ok")
        self.make_baseline([["locked.txt", digest(b"secret")], ["ok.txt", digest(b"ok")]])
        os.chmod(locked, 0)
        try:
            self.assertEqual(self.run_quiet(), 0)
        finally:
            os.chmod(locked, 0o644)
        self.assertEqual(self.classes()["locked.txt"], "UNREADABLE")
        self.assertEqual(self.classes()["ok.txt"], "UNCHANGED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
