"""Security Control Gap and Compliance Status Analyzer.

Inputs:
  controls.csv: control_id, framework, title, criticality, owner
  evidence.csv: control_id, status, evidence_ref, last_tested, notes

Run tests:  python security_control_analyzer.py --test
Run report: python security_control_analyzer.py --controls controls.csv --evidence evidence.csv
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import pandas as pd

ALLOWED_STATUSES = {"PASS", "FAIL", "PARTIAL", "UNTESTED"}
CRITICALITY_WEIGHTS = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
STATUS_WEIGHTS = {"FAIL": 3, "UNTESTED": 2, "PARTIAL": 1, "PASS": 0}
CONTROL_ID_REGEX = re.compile(r"^[A-Z0-9_.-]{2,25}$")
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
REQUIRED_CONTROL_COLUMNS = {"control_id", "framework", "title", "criticality", "owner"}
REQUIRED_EVIDENCE_COLUMNS = {"control_id", "status", "evidence_ref", "last_tested", "notes"}


def validate_safe_path(
    filepath: str | Path,
    base_dir: str | Path | None = None,
    allowed_ext: tuple[str, ...] = (".csv", ".json"),
) -> Path:
    """Resolve a path, enforce its extension, and optionally confine it to base_dir."""
    path = Path(filepath).expanduser().resolve()
    if path.suffix.lower() not in allowed_ext:
        raise ValueError(f"Blocked disallowed file extension: {path.suffix or '(none)'}")
    if base_dir is not None:
        base = Path(base_dir).expanduser().resolve()
        if not path.is_relative_to(base):
            raise ValueError("Path traversal attempt blocked: file outside base directory.")
    return path


def compute_sha256(filepath: Path) -> str:
    """Return a streaming SHA-256 digest for an existing file."""
    digest = hashlib.sha256()
    with filepath.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sanitize_csv_cell(value):
    """Prefix spreadsheet-formula-like text so exported CSV cells are inert."""
    if isinstance(value, str) and value.lstrip().startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def sanitize_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Return a sanitized copy (compatible with older and newer pandas versions)."""
    safe = df.copy()
    for column in safe.columns:
        safe[column] = safe[column].map(sanitize_csv_cell)
    safe.columns = [sanitize_csv_cell(str(column)) for column in safe.columns]
    return safe


def load_and_validate_csv(
    filepath: str | Path,
    required_cols: set[str],
    base_dir: str | Path | None = None,
    max_bytes: int = 5 * 1024 * 1024,
) -> tuple[pd.DataFrame, str]:
    """Load a bounded CSV, validate its schema, and return its source hash."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be greater than zero.")
    path = validate_safe_path(filepath, base_dir=base_dir, allowed_ext=(".csv",))
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    if path.stat().st_size > max_bytes:
        raise ValueError(f"File exceeds maximum allowed size ({max_bytes} bytes).")
    file_hash = compute_sha256(path)
    try:
        df = pd.read_csv(path, dtype=str, keep_default_na=False, encoding="utf-8-sig")
    except (UnicodeDecodeError, pd.errors.ParserError) as exc:
        raise ValueError(f"Could not parse CSV file {path.name}: {exc}") from exc
    missing = required_cols - set(df.columns)
    if missing:
        raise ValueError(f"Schema validation failed. Missing required columns: {sorted(missing)}")
    return df, file_hash


def _require_columns(df: pd.DataFrame, required: set[str], label: str) -> None:
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"{label} missing columns: {sorted(missing)}")


def _normalize_text(series: pd.Series) -> pd.Series:
    return series.fillna("").astype(str).str.strip()


def analyze_compliance(
    controls_df: pd.DataFrame,
    evidence_df: pd.DataFrame,
    stale_after_days: int | None = None,
    as_of: datetime | None = None,
) -> tuple[dict, pd.DataFrame, pd.DataFrame]:
    """Compare baseline controls with evidence and return summary, full results, and gaps.

    The newest dated evidence row is selected for each control. If no usable date exists,
    the last supplied row is retained and flagged as undated. Evidence for unknown control
    IDs is counted in the summary but never creates a baseline control.
    """
    _require_columns(controls_df, REQUIRED_CONTROL_COLUMNS, "Controls")
    _require_columns(evidence_df, REQUIRED_EVIDENCE_COLUMNS, "Evidence")
    if stale_after_days is not None and stale_after_days < 0:
        raise ValueError("stale_after_days cannot be negative.")

    controls = controls_df.copy()
    evidence = evidence_df.copy()
    controls["control_id"] = _normalize_text(controls["control_id"]).str.upper()
    evidence["control_id"] = _normalize_text(evidence["control_id"]).str.upper()

    if controls["control_id"].eq("").any():
        raise ValueError("Controls baseline contains a blank control_id.")
    duplicate_ids = sorted(controls.loc[controls["control_id"].duplicated(keep=False), "control_id"].unique())
    if duplicate_ids:
        raise ValueError(f"Duplicate control_id entries found in controls baseline: {duplicate_ids}")
    invalid_ids = sorted(cid for cid in controls["control_id"] if not CONTROL_ID_REGEX.fullmatch(cid))
    if invalid_ids:
        raise ValueError(f"Invalid control_id format detected: {invalid_ids}")
    if evidence["control_id"].eq("").any():
        raise ValueError("Evidence contains a blank control_id.")

    # Stable sort ensures deterministic selection when timestamps are equal.
    evidence["last_tested_dt"] = pd.to_datetime(evidence["last_tested"], errors="coerce", utc=True)
    evidence["_input_order"] = range(len(evidence))
    evidence = evidence.sort_values(
        ["last_tested_dt", "_input_order"], ascending=[False, False], na_position="last", kind="stable"
    ).drop_duplicates("control_id", keep="first")
    evidence = evidence.drop(columns=["_input_order"])

    unknown_evidence_ids = sorted(set(evidence["control_id"]) - set(controls["control_id"]))
    merged = controls.merge(evidence, on="control_id", how="left", validate="one_to_one", indicator=True)
    merged["evidence_found"] = merged["_merge"].eq("both")
    merged = merged.drop(columns=["_merge"])

    raw_status = _normalize_text(merged["status"]).str.upper()
    invalid_status_count = int((merged["evidence_found"] & ~raw_status.isin(ALLOWED_STATUSES)).sum())
    merged["status"] = raw_status.where(raw_status.isin(ALLOWED_STATUSES), "UNTESTED")
    merged.loc[~merged["evidence_found"], "status"] = "UNTESTED"

    merged["criticality"] = _normalize_text(merged["criticality"]).str.upper().replace("", "MEDIUM")
    invalid_criticalities = sorted(set(merged.loc[~merged["criticality"].isin(CRITICALITY_WEIGHTS), "criticality"]))
    merged["criticality"] = merged["criticality"].where(merged["criticality"].isin(CRITICALITY_WEIGHTS), "MEDIUM")
    merged["crit_weight"] = merged["criticality"].map(CRITICALITY_WEIGHTS).astype(int)
    merged["status_weight"] = merged["status"].map(STATUS_WEIGHTS).astype(int)
    merged["risk_score"] = merged["crit_weight"] * merged["status_weight"]

    merged["last_tested_dt"] = pd.to_datetime(merged["last_tested"], errors="coerce", utc=True)
    merged["evidence_age_days"] = pd.NA
    effective_now = as_of or datetime.now(timezone.utc)
    if effective_now.tzinfo is None:
        effective_now = effective_now.replace(tzinfo=timezone.utc)
    valid_dates = merged["last_tested_dt"].notna()
    merged.loc[valid_dates, "evidence_age_days"] = (
        (pd.Timestamp(effective_now) - merged.loc[valid_dates, "last_tested_dt"]).dt.total_seconds() // 86400
    ).astype("int64")
    merged["evidence_age_days"] = pd.to_numeric(merged["evidence_age_days"], errors="coerce").astype("Int64")
    merged["evidence_stale"] = False
    if stale_after_days is not None:
        merged["evidence_stale"] = merged["evidence_age_days"].gt(stale_after_days).fillna(False)
        # A passing but stale test is not treated as current compliance.
        merged.loc[merged["evidence_stale"] & merged["status"].eq("PASS"), "status"] = "UNTESTED"
        merged["status_weight"] = merged["status"].map(STATUS_WEIGHTS).astype(int)
        merged["risk_score"] = merged["crit_weight"] * merged["status_weight"]

    def priority(row: pd.Series) -> str:
        if row["status"] == "PASS":
            return "P4 - Compliant (Monitor)"
        score = int(row["risk_score"])
        if score >= 9:
            return "P1 - Immediate Action"
        if score >= 6:
            return "P2 - High Priority"
        if score >= 3:
            return "P3 - Scheduled Remediation"
        return "P4 - Low Risk"

    merged["remediation_priority"] = merged.apply(priority, axis=1)
    counts = merged["status"].value_counts().to_dict()
    total = len(merged)
    passed = int(counts.get("PASS", 0))
    summary = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "total_controls": total,
        "passed": passed,
        "failed": int(counts.get("FAIL", 0)),
        "partial": int(counts.get("PARTIAL", 0)),
        "untested": int(counts.get("UNTESTED", 0)),
        "compliance_rate_pct": round(passed / total * 100, 2) if total else 0.0,
        "non_compliant_or_untested": total - passed,
        "unknown_evidence_control_ids": unknown_evidence_ids,
        "invalid_evidence_status_count": invalid_status_count,
        "invalid_criticality_values_defaulted_to_medium": invalid_criticalities,
        "stale_after_days": stale_after_days,
    }
    gaps = merged.loc[merged["status"].ne("PASS")].sort_values(
        ["risk_score", "control_id"], ascending=[False, True], kind="stable"
    ).copy()
    drop_internal = ["last_tested_dt"]
    full = merged.drop(columns=drop_internal).copy()
    gaps = gaps.drop(columns=drop_internal).copy()
    return summary, full, gaps


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as temp:
        temp.write(content)
        temp_path = Path(temp.name)
    temp_path.replace(path)


def export_remediation_report(
    gaps_df: pd.DataFrame,
    summary: dict,
    output_csv: str | Path,
    audit_json: str | Path,
    base_dir: str | Path | None = None,
) -> dict:
    """Write a sanitized remediation CSV and JSON manifest with its SHA-256 digest."""
    csv_path = validate_safe_path(output_csv, base_dir=base_dir, allowed_ext=(".csv",))
    json_path = validate_safe_path(audit_json, base_dir=base_dir, allowed_ext=(".json",))
    if csv_path == json_path:
        raise ValueError("CSV report and JSON audit manifest must use different paths.")
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    safe_gaps = sanitize_dataframe(gaps_df)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="", dir=csv_path.parent, delete=False) as temp:
        safe_gaps.to_csv(temp, index=False)
        temp_path = Path(temp.name)
    temp_path.replace(csv_path)

    record = {
        "summary": summary,
        "remediation_report_file": csv_path.name,
        "remediation_report_sha256": compute_sha256(csv_path),
    }
    _atomic_write_text(json_path, json.dumps(record, indent=2, default=str) + "\n")
    return record


def run_tests() -> bool:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestComplianceAnalyzer)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return result.wasSuccessful()


class TestComplianceAnalyzer(unittest.TestCase):
    def setUp(self):
        self.controls = pd.DataFrame([
            {"control_id": "AC-01", "framework": "NIST 800-53", "title": "Access Control Policy", "criticality": "High", "owner": "IAM"},
            {"control_id": "AC-02", "framework": "NIST 800-53", "title": "Account Management", "criticality": "Critical", "owner": "IAM"},
            {"control_id": "AU-06", "framework": "NIST 800-53", "title": "Audit Review", "criticality": "High", "owner": "SecOps"},
            {"control_id": "CM-02", "framework": "NIST 800-53", "title": "Baseline Config", "criticality": "Medium", "owner": "Infra"},
            {"control_id": "PE-03", "framework": "NIST 800-53", "title": "Physical Access", "criticality": "Low", "owner": "Facilities"},
        ])
        self.evidence = pd.DataFrame([
            {"control_id": "AC-01", "status": "Pass", "evidence_ref": "DOC-01", "last_tested": "2026-10-01", "notes": "OK"},
            {"control_id": "AC-02", "status": "Fail", "evidence_ref": "LOG-99", "last_tested": "2026-11-01", "notes": "=cmd|/C calc!A0 Missing MFA"},
            {"control_id": "AU-06", "status": "Partial", "evidence_ref": "SIEM-2", "last_tested": "2026-11-10", "notes": "Missing cloud logs"},
        ])

    def test_gap_detection_and_scoring(self):
        summary, _, gaps = analyze_compliance(self.controls, self.evidence)
        self.assertEqual((summary["total_controls"], summary["passed"], summary["failed"]), (5, 1, 1))
        self.assertEqual((summary["partial"], summary["untested"], summary["compliance_rate_pct"]), (1, 2, 20.0))
        self.assertEqual(gaps.iloc[0]["control_id"], "AC-02")
        self.assertEqual(gaps.iloc[0]["risk_score"], 12)
        self.assertEqual(gaps.iloc[0]["remediation_priority"], "P1 - Immediate Action")

    def test_formula_injection_is_neutralized(self):
        safe = sanitize_dataframe(self.evidence)
        self.assertTrue(safe.loc[1, "notes"].startswith("'=cmd"))
        self.assertEqual(safe.loc[0, "notes"], "OK")

    def test_latest_evidence_wins(self):
        extra = pd.DataFrame([{"control_id": "AC-01", "status": "FAIL", "evidence_ref": "NEW", "last_tested": "2026-11-20", "notes": "new result"}])
        _, full, _ = analyze_compliance(self.controls, pd.concat([self.evidence, extra], ignore_index=True))
        row = full.loc[full.control_id.eq("AC-01")].iloc[0]
        self.assertEqual(row.status, "FAIL")
        self.assertEqual(row.evidence_ref, "NEW")

    def test_invalid_status_becomes_untested_and_is_counted(self):
        evidence = self.evidence.copy()
        evidence.loc[0, "status"] = "MAYBE"
        summary, full, _ = analyze_compliance(self.controls, evidence)
        self.assertEqual(summary["invalid_evidence_status_count"], 1)
        self.assertEqual(full.loc[full.control_id.eq("AC-01"), "status"].iloc[0], "UNTESTED")

    def test_unknown_evidence_id_is_reported(self):
        evidence = pd.concat([self.evidence, pd.DataFrame([{"control_id": "ZZ-99", "status": "PASS", "evidence_ref": "X", "last_tested": "2026-11-20", "notes": "orphan"}])], ignore_index=True)
        summary, _, _ = analyze_compliance(self.controls, evidence)
        self.assertEqual(summary["unknown_evidence_control_ids"], ["ZZ-99"])

    def test_stale_pass_is_reclassified_when_threshold_enabled(self):
        fixed_now = datetime(2026, 11, 29, tzinfo=timezone.utc)
        summary, full, _ = analyze_compliance(self.controls, self.evidence, stale_after_days=30, as_of=fixed_now)
        row = full.loc[full.control_id.eq("AC-01")].iloc[0]
        self.assertTrue(bool(row.evidence_stale))
        self.assertEqual(row.status, "UNTESTED")
        self.assertGreaterEqual(summary["untested"], 1)

    def test_duplicate_baseline_ids_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate control_id"):
            analyze_compliance(pd.concat([self.controls, self.controls.iloc[[0]]]), self.evidence)

    def test_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with self.assertRaisesRegex(ValueError, "Path traversal"):
                validate_safe_path(str(Path(temp_dir).parent / "outside.csv"), base_dir=temp_dir, allowed_ext=(".csv",))

    def test_export_hash_matches_file(self):
        summary, _, gaps = analyze_compliance(self.controls, self.evidence)
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "reports" / "gaps.csv"
            json_path = Path(temp_dir) / "audit" / "manifest.json"
            record = export_remediation_report(gaps, summary, csv_path, json_path, base_dir=temp_dir)
            self.assertEqual(record["remediation_report_sha256"], compute_sha256(csv_path))
            self.assertTrue(json_path.is_file())
            exported = pd.read_csv(csv_path, dtype=str, keep_default_na=False)
            self.assertTrue(exported.loc[exported.control_id.eq("AC-02"), "notes"].iloc[0].startswith("'=cmd"))


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare security controls with assessment evidence.")
    parser.add_argument("--controls", help="Path to controls CSV")
    parser.add_argument("--evidence", help="Path to evidence CSV")
    parser.add_argument("--output", default="remediation_report.csv", help="Output remediation CSV")
    parser.add_argument("--audit", default="audit_manifest.json", help="Output audit JSON")
    parser.add_argument("--base-dir", help="Optional directory that confines all input/output paths")
    parser.add_argument("--max-bytes", type=int, default=5 * 1024 * 1024, help="Maximum size per input CSV")
    parser.add_argument("--stale-after-days", type=int, help="Optionally treat passing evidence older than N days as untested")
    parser.add_argument("--test", action="store_true", help="Run automated unit tests")
    args = parser.parse_args(argv)

    if args.test:
        return 0 if run_tests() else 1
    if not args.controls or not args.evidence:
        parser.error("--controls and --evidence are required unless --test is used")
    try:
        controls, controls_hash = load_and_validate_csv(args.controls, REQUIRED_CONTROL_COLUMNS, args.base_dir, args.max_bytes)
        evidence, evidence_hash = load_and_validate_csv(args.evidence, REQUIRED_EVIDENCE_COLUMNS, args.base_dir, args.max_bytes)
        summary, full, gaps = analyze_compliance(controls, evidence, stale_after_days=args.stale_after_days)
        audit = export_remediation_report(gaps, summary, args.output, args.audit, args.base_dir)
        audit["input_sha256"] = {"controls": controls_hash, "evidence": evidence_hash}
        # Update manifest with input hashes after report export.
        _atomic_write_text(validate_safe_path(args.audit, args.base_dir, (".json",)), json.dumps(audit, indent=2, default=str) + "\n")
        print(json.dumps(summary, indent=2))
        print(f"\nRemediation report: {Path(args.output).resolve()}")
        print(f"Audit manifest:     {Path(args.audit).resolve()}")
        print(f"Controls analyzed:  {len(full)} | Gaps: {len(gaps)}")
        return 0
    except (OSError, ValueError, pd.errors.EmptyDataError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
