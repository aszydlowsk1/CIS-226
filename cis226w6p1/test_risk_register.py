"""
Test suite for risk_register.py (Week 6 Project 1).

Run:  python test_risk_register.py -v

Every malformed-input test writes a COPY of the data into a temporary folder,
so the original risk_register_input.csv is never touched.
"""

import csv
import shutil
import tempfile
import unittest
from pathlib import Path

import pandas as pd

import risk_register as rr

HERE = Path(__file__).resolve().parent
GOOD_CSV = HERE / "risk_register_input.csv"


def write_variant(folder, mutate=None, header=None):
    """Copy the real CSV into `folder`, optionally editing rows, and return the path."""
    with open(GOOD_CSV, newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    cols = rows[0]
    records = [dict(zip(cols, r)) for r in rows[1:]]
    if mutate:
        records = mutate(records)
    path = Path(folder) / "variant.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=header or cols)
        writer.writeheader()
        writer.writerows(records)
    return path


def set_field(risk_id, field, value):
    def mutate(records):
        for rec in records:
            if rec["Risk_ID"] == risk_id:
                rec[field] = value
        return records
    return mutate


class RiskRegisterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.register = rr.build_risk_register(rr.load_and_validate_data(GOOD_CSV))

    def row(self, risk_id):
        return self.register[self.register["Risk_ID"] == risk_id].iloc[0]

    def assert_rejected(self, path, fragment):
        with self.assertRaises(rr.RiskDataError) as ctx:
            rr.load_and_validate_data(path)
        self.assertIn(fragment, str(ctx.exception))

    # ---------------- positive tests (known results) ----------------
    def test_01_r001_inherent_25_residual_12_high(self):
        r = self.row("R-001")
        self.assertEqual((r.Inherent_Risk, r.Residual_Risk, r.Risk_Level), (25, 12, "High"))
        self.assertEqual(r.Inherent_Level, "Critical")

    def test_02_r001_open_and_due_1112_is_overdue(self):
        self.assertTrue(self.row("R-001").Overdue)
        self.assertEqual(self.row("R-001").Days_Overdue, 10)

    def test_03_closed_treatment_never_overdue_even_with_old_date(self):
        path = write_variant(self.tmp, set_field("R-007", "Due_Date", "2026-11-01"))
        reg = rr.build_risk_register(rr.load_and_validate_data(path))
        r = reg[reg["Risk_ID"] == "R-007"].iloc[0]
        self.assertEqual(r.Treatment_Status, "Closed")
        self.assertFalse(r.Overdue)
        self.assertEqual(r.Days_Overdue, 0)

    def test_04_due_date_equal_to_assessment_date_is_not_overdue(self):
        path = write_variant(self.tmp, set_field("R-009", "Due_Date", "2026-11-22"))
        reg = rr.build_risk_register(rr.load_and_validate_data(path))
        self.assertFalse(reg[reg["Risk_ID"] == "R-009"].iloc[0].Overdue)

    def test_05_aggregate_counts(self):
        self.assertEqual(len(self.register), 10)
        self.assertEqual(int(self.register["Overdue"].sum()), 5)
        counts = self.register["Risk_Level"].value_counts().to_dict()
        self.assertEqual(counts, {"Medium": 6, "Low": 3, "High": 1})

    def test_06_sort_is_residual_desc_then_id_asc(self):
        # Residuals: 12, 9, 9, 8, 8, 6, 6, 4, 4, 3 -> ties broken by Risk_ID A to Z
        expected = ["R-001", "R-004", "R-010", "R-002", "R-005",
                    "R-006", "R-007", "R-003", "R-009", "R-008"]
        self.assertEqual(self.register["Risk_ID"].tolist(), expected)

    def test_07_level_band_boundaries(self):
        scores = pd.Series([1, 5, 6, 11, 12, 19, 20, 25])
        expected = ["Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]
        self.assertEqual(rr.assign_risk_level(scores).tolist(), expected)

    def test_08_residual_higher_than_inherent_is_flagged_not_corrected(self):
        def mutate(records):
            for rec in records:
                if rec["Risk_ID"] == "R-009":
                    rec["Inherent_Likelihood"], rec["Inherent_Impact"] = "1", "1"
                    rec["Residual_Likelihood"], rec["Residual_Impact"] = "3", "3"
            return records
        reg = rr.build_risk_register(rr.load_and_validate_data(write_variant(self.tmp, mutate)))
        r = reg[reg["Risk_ID"] == "R-009"].iloc[0]
        self.assertTrue(r.Residual_Exceeds_Inherent)
        self.assertEqual((r.Inherent_Risk, r.Residual_Risk), (1, 9))   # values untouched
        self.assertIn("Residual exceeds inherent", r.Review_Flag)
        self.assertTrue(r.Review_Priority.startswith("P1"))

    def test_09_source_file_unchanged_after_full_run(self):
        before = rr.sha256_of(GOOD_CSV)
        out = Path(self.tmp) / "out.csv"
        rr.export_register(self.register, out)
        self.assertEqual(before, rr.sha256_of(GOOD_CSV))
        self.assertTrue(out.exists())

    def test_10_export_refuses_to_overwrite_source(self):
        with self.assertRaises(rr.RiskDataError):
            rr.export_register(self.register, GOOD_CSV)

    def test_11_csv_formula_injection_is_neutralized(self):
        path = write_variant(self.tmp, set_field("R-002", "Risk_Description", "=HYPERLINK(\"http://x\")"))
        reg = rr.build_risk_register(rr.load_and_validate_data(path))
        out = Path(self.tmp) / "out.csv"
        rr.export_register(reg, out, input_path=path)
        text = out.read_text(encoding="utf-8")
        self.assertIn("'=HYPERLINK", text)
        self.assertNotIn(",=HYPERLINK", text)
        self.assertNotIn("\n=HYPERLINK", text)

    # ---------------- negative tests (must be rejected) ----------------
    def test_12_reject_score_zero(self):
        self.assert_rejected(write_variant(self.tmp, set_field("R-001", "Inherent_Likelihood", "0")),
                             "Inherent_Likelihood must be a whole number from 1 to 5")

    def test_13_reject_score_six(self):
        self.assert_rejected(write_variant(self.tmp, set_field("R-003", "Residual_Impact", "6")),
                             "Residual_Impact must be a whole number from 1 to 5")

    def test_14_reject_duplicate_risk_id(self):
        self.assert_rejected(write_variant(self.tmp, set_field("R-002", "Risk_ID", "R-001")),
                             "Duplicate Risk_ID")

    def test_15_reject_malformed_dates(self):
        for bad in ["2026-13-45", "11/12/2026", "not-a-date", ""]:
            with self.subTest(bad=bad):
                self.assert_rejected(write_variant(self.tmp, set_field("R-001", "Due_Date", bad)),
                                     "Due_Date must be a real date")

    def test_16_reject_nonnumeric_blank_and_decimal_scores(self):
        for bad in ["abc", "", "3.5", "-2", "5 5"]:
            with self.subTest(bad=bad):
                self.assert_rejected(write_variant(self.tmp, set_field("R-004", "Inherent_Impact", bad)),
                                     "Inherent_Impact must be a whole number from 1 to 5")

    def test_17_reject_header_only_file(self):
        path = write_variant(self.tmp, mutate=lambda recs: [])
        self.assert_rejected(path, "no risk records")

    def test_18_reject_zero_byte_file(self):
        path = Path(self.tmp) / "empty.csv"
        path.write_bytes(b"")
        self.assert_rejected(path, "empty")

    def test_19_reject_missing_column(self):
        cols = [c for c in rr.REQUIRED_COLUMNS if c != "Owner"]
        path = write_variant(self.tmp, header=cols + ["Extra"], mutate=lambda recs: [
            {k: v for k, v in rec.items() if k != "Owner"} | {"Extra": "x"} for rec in recs])
        self.assert_rejected(path, "Missing required column")

    def test_20_reject_unknown_status_and_strategy(self):
        self.assert_rejected(write_variant(self.tmp, set_field("R-005", "Treatment_Status", "Done")),
                             "Unknown Treatment_Status")
        self.assert_rejected(write_variant(self.tmp, set_field("R-005", "Treatment_Strategy", "Ignore")),
                             "Unknown Treatment_Strategy")

    def test_21_reject_blank_text_field(self):
        self.assert_rejected(write_variant(self.tmp, set_field("R-006", "Owner", "   ")),
                             "Owner is blank")

    def test_22_reject_unsafe_risk_id(self):
        self.assert_rejected(write_variant(self.tmp, set_field("R-006", "Risk_ID", "=cmd|' /C calc'!A0")),
                             "Risk_ID must be letters, digits")

    def test_23_missing_file_raises_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            rr.load_and_validate_data(Path(self.tmp) / "does_not_exist.csv")

    def test_24_all_errors_reported_together_with_row_numbers(self):
        def mutate(records):
            records[0]["Inherent_Likelihood"] = "0"     # CSV row 2
            records[2]["Due_Date"] = "bad"              # CSV row 4
            return records
        with self.assertRaises(rr.RiskDataError) as ctx:
            rr.load_and_validate_data(write_variant(self.tmp, mutate))
        msg = str(ctx.exception)
        self.assertIn("row(s) [2]", msg)
        self.assertIn("row(s) [4]", msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
