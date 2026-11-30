"""Critical thinking extension: groups remediation gaps by control owner.

Run (after security_control_analyzer.py is in the same folder):
  python owner_summary_extension.py --controls controls.csv --evidence evidence.csv
  python owner_summary_extension.py --test
"""

import argparse
import sys
import unittest

import pandas as pd

from security_control_analyzer import (
    REQUIRED_CONTROL_COLUMNS,
    REQUIRED_EVIDENCE_COLUMNS,
    analyze_compliance,
    load_and_validate_csv,
    sanitize_dataframe,
    validate_safe_path,
)


def summarize_by_owner(gaps_df: pd.DataFrame) -> pd.DataFrame:
    """Return one row per owner: gap count, total risk, worst single score, and fail count."""
    columns = ["owner", "gap_count", "total_risk_score", "highest_risk_score", "failed_controls"]
    if gaps_df.empty:
        return pd.DataFrame(columns=columns)
    grouped = gaps_df.groupby("owner").agg(
        gap_count=("control_id", "count"),
        total_risk_score=("risk_score", "sum"),
        highest_risk_score=("risk_score", "max"),
        failed_controls=("status", lambda s: int((s == "FAIL").sum())),
    )
    result = grouped.reset_index().sort_values(
        ["total_risk_score", "owner"], ascending=[False, True], kind="stable"
    )
    return result.reset_index(drop=True)


class TestOwnerSummary(unittest.TestCase):
    def test_owner_totals_and_order(self):
        gaps = pd.DataFrame([
            {"control_id": "AC-02", "owner": "IAM", "risk_score": 12, "status": "FAIL"},
            {"control_id": "CM-02", "owner": "Infra", "risk_score": 4, "status": "UNTESTED"},
            {"control_id": "AU-06", "owner": "SecOps", "risk_score": 3, "status": "PARTIAL"},
            {"control_id": "PE-03", "owner": "Facilities", "risk_score": 2, "status": "UNTESTED"},
        ])
        result = summarize_by_owner(gaps)
        self.assertEqual(result.loc[0, "owner"], "IAM")
        self.assertEqual(int(result.loc[0, "total_risk_score"]), 12)
        self.assertEqual(int(result.loc[0, "failed_controls"]), 1)
        self.assertEqual(list(result["owner"]), ["IAM", "Infra", "SecOps", "Facilities"])

    def test_two_gaps_same_owner_are_added(self):
        gaps = pd.DataFrame([
            {"control_id": "A-1", "owner": "IAM", "risk_score": 12, "status": "FAIL"},
            {"control_id": "A-2", "owner": "IAM", "risk_score": 6, "status": "UNTESTED"},
        ])
        result = summarize_by_owner(gaps)
        self.assertEqual(int(result.loc[0, "gap_count"]), 2)
        self.assertEqual(int(result.loc[0, "total_risk_score"]), 18)
        self.assertEqual(int(result.loc[0, "highest_risk_score"]), 12)

    def test_empty_gaps_returns_empty_table(self):
        self.assertTrue(summarize_by_owner(pd.DataFrame()).empty)


def main() -> int:
    parser = argparse.ArgumentParser(description="Owner-level remediation workload summary.")
    parser.add_argument("--controls")
    parser.add_argument("--evidence")
    parser.add_argument("--output", default="owner_summary.csv")
    parser.add_argument("--base-dir")
    parser.add_argument("--test", action="store_true")
    args = parser.parse_args()
    if args.test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestOwnerSummary)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if not args.controls or not args.evidence:
        parser.error("--controls and --evidence are required unless --test is used")
    try:
        controls, _ = load_and_validate_csv(args.controls, REQUIRED_CONTROL_COLUMNS, args.base_dir)
        evidence, _ = load_and_validate_csv(args.evidence, REQUIRED_EVIDENCE_COLUMNS, args.base_dir)
        _, _, gaps = analyze_compliance(controls, evidence)
        owners = summarize_by_owner(gaps)
        out_path = validate_safe_path(args.output, args.base_dir, (".csv",))
        sanitize_dataframe(owners).to_csv(out_path, index=False, encoding="utf-8")
        print(owners.to_string(index=False))
        print(f"\nSaved: {out_path}")
        return 0
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
