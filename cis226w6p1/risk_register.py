"""
Week 6 GRC - Project 1: Cybersecurity Risk Register and Risk Scoring Tool
Python Scripting for Cybersecurity (Dr. Gillespie)

PURPOSE
    Reads risk_register_input.csv, validates it, calculates inherent and
    residual risk, assigns risk levels, flags overdue treatments, and exports
    a management-ready register (management_risk_register.csv) plus a short
    management summary (management_summary.txt).

RISK MODEL (classroom convention from the Week 6 lab guide, NOT a NIST formula)
    Inherent Risk = Inherent Likelihood x Inherent Impact   (each factor 1-5)
    Residual Risk = Residual Likelihood x Residual Impact    (each factor 1-5)
    Low = 1-5, Medium = 6-11, High = 12-19, Critical = 20-25
    Overdue = Due_Date is strictly before 2026-11-22 AND status is not Closed

RULES THIS SCRIPT FOLLOWS
    * The source CSV is opened read-only and never modified (SHA-256 checked).
    * Invalid data stops the run with a clear error; nothing is silently fixed.
    * A residual score higher than inherent is FLAGGED, never "corrected".
    * Output is a set of risk ESTIMATES, not proof of an incident or of a
      verified control.
"""

from pathlib import Path
import hashlib
import re

import pandas as pd

# ---------------------------------------------------------------------------
# Configuration (paths resolve relative to this file, so it runs the same from
# Spyder, a terminal, or a different working directory)
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "risk_register_input.csv"
OUTPUT_FILE = BASE_DIR / "management_risk_register.csv"
SUMMARY_FILE = BASE_DIR / "management_summary.txt"

ASSESSMENT_DATE = pd.Timestamp("2026-11-22")   # fixed by the lab guide
MAX_ROWS = 10_000                              # guard against oversized input

REQUIRED_COLUMNS = [
    "Risk_ID", "Risk_Description",
    "Inherent_Likelihood", "Inherent_Impact",
    "Residual_Likelihood", "Residual_Impact",
    "Treatment_Strategy", "Due_Date", "Treatment_Status", "Owner",
]
TEXT_COLUMNS = [
    "Risk_ID", "Risk_Description", "Treatment_Strategy",
    "Treatment_Status", "Owner",
]
SCORE_COLUMNS = [
    "Inherent_Likelihood", "Inherent_Impact",
    "Residual_Likelihood", "Residual_Impact",
]
VALID_SCORES = {"1", "2", "3", "4", "5"}
ALLOWED_STATUSES = {"Open", "In Progress", "Closed"}
ALLOWED_STRATEGIES = {"Mitigate", "Transfer", "Accept", "Avoid"}
RISK_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")

LEVEL_BINS = [0, 5, 11, 19, 25]
LEVEL_LABELS = ["Low", "Medium", "High", "Critical"]

# Characters that make Excel/Sheets treat a cell as a formula (CSV injection).
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class RiskDataError(ValueError):
    """Raised when the input data fails validation."""


# ---------------------------------------------------------------------------
# 1. Load and validate
# ---------------------------------------------------------------------------
def sha256_of(file_path: Path) -> str:
    """Return the SHA-256 fingerprint of a file (used to prove it is unchanged)."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_and_validate_data(file_path: Path) -> pd.DataFrame:
    """Read the CSV as text, check every rule, and return a typed DataFrame.

    All problems found are reported together, with CSV row numbers
    (row 1 is the header), so the person fixing the file sees everything at once.
    """
    file_path = Path(file_path)
    if not file_path.is_file():
        raise FileNotFoundError(
            f"Input file not found: {file_path}\n"
            "Place risk_register_input.csv in the same folder as this script."
        )

    # dtype=str and keep_default_na=False: nothing is converted behind our back,
    # so "abc", "" and "3.5" stay visible and can be rejected explicitly.
    try:
        raw = pd.read_csv(file_path, dtype=str, keep_default_na=False,
                          encoding="utf-8-sig")
    except pd.errors.EmptyDataError as exc:
        raise RiskDataError("The input CSV is empty (no header row).") from exc
    except UnicodeDecodeError as exc:
        raise RiskDataError("The input CSV is not valid UTF-8 text.") from exc
    except pd.errors.ParserError as exc:
        raise RiskDataError(f"The input CSV could not be parsed: {exc}") from exc

    if raw.empty:
        raise RiskDataError("The input CSV has a header but no risk records.")
    if len(raw) > MAX_ROWS:
        raise RiskDataError(f"Input has {len(raw)} rows; the limit is {MAX_ROWS}.")

    missing = [c for c in REQUIRED_COLUMNS if c not in raw.columns]
    if missing:
        raise RiskDataError(f"Missing required column(s): {missing}")

    df = raw[REQUIRED_COLUMNS].copy()   # work on a copy of only the needed fields
    errors = []

    def csv_rows(mask):
        return (df.index[mask] + 2).tolist()   # +2: header is row 1, index starts 0

    # Text fields: present, trimmed, nonblank.
    for col in TEXT_COLUMNS:
        df[col] = df[col].str.strip()
        blank = df[col].eq("")
        if blank.any():
            errors.append(f"{col} is blank on CSV row(s) {csv_rows(blank)}")

    # Risk_ID: safe characters only, and unique.
    bad_id = ~df["Risk_ID"].str.match(RISK_ID_PATTERN) & df["Risk_ID"].ne("")
    if bad_id.any():
        errors.append("Risk_ID must be letters, digits, '-' or '_' "
                      f"(max 32 chars); bad on CSV row(s) {csv_rows(bad_id)}")
    dup = df["Risk_ID"].duplicated(keep=False) & df["Risk_ID"].ne("")
    if dup.any():
        errors.append(f"Duplicate Risk_ID value(s): {sorted(set(df.loc[dup, 'Risk_ID']))}")

    # Allowed value lists.
    bad_status = ~df["Treatment_Status"].isin(ALLOWED_STATUSES) & df["Treatment_Status"].ne("")
    if bad_status.any():
        errors.append(f"Unknown Treatment_Status on CSV row(s) {csv_rows(bad_status)}; "
                      f"allowed: {sorted(ALLOWED_STATUSES)}")
    bad_strategy = ~df["Treatment_Strategy"].isin(ALLOWED_STRATEGIES) & df["Treatment_Strategy"].ne("")
    if bad_strategy.any():
        errors.append(f"Unknown Treatment_Strategy on CSV row(s) {csv_rows(bad_strategy)}; "
                      f"allowed: {sorted(ALLOWED_STRATEGIES)}")

    # Scores: whole numbers 1-5 only. "0", "6", "3.5", "abc" and "" are rejected.
    for col in SCORE_COLUMNS:
        df[col] = df[col].str.strip()
        bad_score = ~df[col].isin(VALID_SCORES)
        if bad_score.any():
            errors.append(f"{col} must be a whole number from 1 to 5; "
                          f"invalid on CSV row(s) {csv_rows(bad_score)}")

    # Dates: strict YYYY-MM-DD. Anything else becomes NaT and is rejected.
    due = pd.to_datetime(df["Due_Date"].str.strip(), format="%Y-%m-%d", errors="coerce")
    bad_date = due.isna()
    if bad_date.any():
        errors.append("Due_Date must be a real date in YYYY-MM-DD format; "
                      f"invalid on CSV row(s) {csv_rows(bad_date)}")

    if errors:
        raise RiskDataError("Input validation failed:\n  - " + "\n  - ".join(errors))

    # Only reached when every check passed, so these conversions cannot hide bad data.
    for col in SCORE_COLUMNS:
        df[col] = df[col].astype(int)
    df["Due_Date"] = due
    return df


def inspect_data(df: pd.DataFrame) -> None:
    """Lab step 3: print head, info, columns and missing-value counts."""
    print("---------- DATA INSPECTION ----------")
    print(df.head())
    print()
    df.info()
    print("\nColumns:", list(df.columns))
    print("\nMissing values per column:")
    print(df.isna().sum())


# ---------------------------------------------------------------------------
# 2. Calculations
# ---------------------------------------------------------------------------
def assign_risk_level(scores: pd.Series) -> pd.Series:
    """Map 1-25 scores to Low/Medium/High/Critical using the lab bands.

    pd.cut uses right-inclusive bins: (0,5]=Low, (5,11]=Medium,
    (11,19]=High, (19,25]=Critical, which matches 1-5 / 6-11 / 12-19 / 20-25.
    """
    return pd.cut(scores, bins=LEVEL_BINS, labels=LEVEL_LABELS).astype(str)


def build_risk_register(df: pd.DataFrame, assessment_date: pd.Timestamp = ASSESSMENT_DATE) -> pd.DataFrame:
    """Return the scored register: scores, levels, overdue, flags, priority."""
    reg = df.copy()

    # Vectorized scoring: one multiplication for the whole column.
    reg["Inherent_Risk"] = reg["Inherent_Likelihood"] * reg["Inherent_Impact"]
    reg["Residual_Risk"] = reg["Residual_Likelihood"] * reg["Residual_Impact"]
    reg["Inherent_Level"] = assign_risk_level(reg["Inherent_Risk"])
    reg["Risk_Level"] = assign_risk_level(reg["Residual_Risk"])   # headline = residual

    # Inherent score is always >= 1 (validated), so this cannot divide by zero.
    reg["Risk_Reduction_Pct"] = (
        (reg["Inherent_Risk"] - reg["Residual_Risk"]) / reg["Inherent_Risk"] * 100
    ).round(1)

    # Overdue: due date strictly before the assessment date AND not Closed.
    reg["Overdue"] = (reg["Due_Date"] < assessment_date) & (reg["Treatment_Status"] != "Closed")
    reg["Days_Overdue"] = (assessment_date - reg["Due_Date"]).dt.days.where(reg["Overdue"], 0)

    # Review flags: reported for a human to investigate, never auto-corrected.
    exceeds = reg["Residual_Risk"] > reg["Inherent_Risk"]
    accepted_risky = (reg["Treatment_Strategy"] == "Accept") & (reg["Risk_Level"] != "Low")
    closed_risky = (reg["Treatment_Status"] == "Closed") & reg["Risk_Level"].isin(["High", "Critical"])
    reg["Residual_Exceeds_Inherent"] = exceeds
    reg["Review_Flag"] = [
        "; ".join(filter(None, [
            "Residual exceeds inherent (check scoring)" if e else "",
            "Accepted with Medium+ residual (needs formal sign-off)" if a else "",
            "Closed but residual still High/Critical (verify control)" if c else "",
        ]))
        for e, a, c in zip(exceeds, accepted_risky, closed_risky)
    ]

    # Review priority: classroom triage heuristic (documented, not a standard).
    high = reg["Risk_Level"].isin(["High", "Critical"])
    reg["Review_Priority"] = "P3 - Monitor"
    reg.loc[(high | reg["Overdue"] & (reg["Risk_Level"] == "Medium")), "Review_Priority"] = "P2 - Review soon"
    reg.loc[(high & reg["Overdue"]) | exceeds, "Review_Priority"] = "P1 - Escalate"

    # Deterministic order: residual score high to low, then Risk_ID A to Z.
    reg = reg.sort_values(by=["Residual_Risk", "Risk_ID"], ascending=[False, True],
                          kind="stable").reset_index(drop=True)
    return reg


def build_heat_map(reg: pd.DataFrame) -> pd.DataFrame:
    """5x5 grid of how many risks sit in each residual likelihood/impact cell."""
    grid = pd.crosstab(reg["Residual_Likelihood"], reg["Residual_Impact"])
    return grid.reindex(index=[5, 4, 3, 2, 1], columns=[1, 2, 3, 4, 5], fill_value=0)


# ---------------------------------------------------------------------------
# 3. Output
# ---------------------------------------------------------------------------
def neutralize_formula(value):
    """Prefix a quote if text starts with a spreadsheet formula character."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def export_register(reg: pd.DataFrame, output_path: Path, input_path: Path = INPUT_FILE) -> None:
    """Write the register to CSV without ever touching the source file."""
    if Path(output_path).resolve() == Path(input_path).resolve():
        raise RiskDataError("Refusing to overwrite the source CSV.")
    out = reg.copy()
    out["Due_Date"] = out["Due_Date"].dt.strftime("%Y-%m-%d")
    for col in TEXT_COLUMNS + ["Review_Flag"]:
        out[col] = out[col].map(neutralize_formula)   # blocks CSV formula injection
    ordered = [
        "Risk_ID", "Risk_Description", "Owner", "Treatment_Strategy",
        "Treatment_Status", "Due_Date",
        "Inherent_Likelihood", "Inherent_Impact", "Inherent_Risk", "Inherent_Level",
        "Residual_Likelihood", "Residual_Impact", "Residual_Risk", "Risk_Level",
        "Risk_Reduction_Pct", "Overdue", "Days_Overdue",
        "Residual_Exceeds_Inherent", "Review_Flag", "Review_Priority",
    ]
    out[ordered].to_csv(output_path, index=False)


def build_management_paragraph(reg: pd.DataFrame) -> str:
    """Management paragraph: top risks, overdue work, and honest limitations."""
    top = reg.head(3)
    top_text = "; ".join(
        f"{r.Risk_ID} ({r.Risk_Description}, residual {r.Residual_Risk}, {r.Risk_Level})"
        for r in top.itertuples()
    )
    overdue = reg[reg["Overdue"]]
    overdue_ids = ", ".join(overdue["Risk_ID"]) if len(overdue) else "none"
    p1 = reg[reg["Review_Priority"].str.startswith("P1")]["Risk_ID"].tolist()
    return (
        f"Of {len(reg)} risks assessed as of {ASSESSMENT_DATE:%Y-%m-%d}, the highest residual "
        f"risks are: {top_text}. {len(overdue)} treatment action(s) are overdue ({overdue_ids}). "
        f"Priority 1 escalations: {', '.join(p1) if p1 else 'none'}. "
        "Limitations: these are risk estimates from a synthetic register using a classroom "
        "scoring matrix, not a NIST-prescribed formula. They do not show that an incident "
        "occurred, and a Closed status or a lower residual score has not been independently "
        "verified by this program."
    )


def print_management_summary(reg: pd.DataFrame) -> str:
    """Print the console summary and return the management paragraph."""
    print("\n========== EXECUTIVE SUMMARY ==========")
    print(f"Assessment date: {ASSESSMENT_DATE:%Y-%m-%d}")
    print(f"Total risks tracked: {len(reg)}")
    print(f"High/Critical residual risks: {int(reg['Risk_Level'].isin(['High', 'Critical']).sum())}")
    print(f"Overdue treatment actions: {int(reg['Overdue'].sum())}")
    print(f"Residual-exceeds-inherent review flags: {int(reg['Residual_Exceeds_Inherent'].sum())}")

    print("\nResidual risk-level distribution:")
    counts = reg["Risk_Level"].value_counts()
    for level in ["Critical", "High", "Medium", "Low"]:
        print(f"  {level}: {int(counts.get(level, 0))}")

    print("\nTop five risks by residual score:")
    cols = ["Risk_ID", "Risk_Description", "Residual_Risk", "Risk_Level",
            "Treatment_Status", "Overdue", "Review_Priority"]
    print(reg[cols].head(5).to_string(index=False))

    print("\nOverdue treatment actions:")
    overdue = reg[reg["Overdue"]].sort_values("Days_Overdue", ascending=False)
    print(overdue[["Risk_ID", "Risk_Description", "Due_Date", "Days_Overdue"]]
          .to_string(index=False, formatters={"Due_Date": lambda d: f"{d:%Y-%m-%d}"}))

    print("\nResidual heat map (rows = likelihood 5..1, columns = impact 1..5, cell = # risks):")
    print(build_heat_map(reg).to_string())

    paragraph = build_management_paragraph(reg)
    print("\nManagement paragraph:\n" + paragraph)
    return paragraph


# ---------------------------------------------------------------------------
# 4. Main
# ---------------------------------------------------------------------------
def main() -> None:
    fingerprint_before = sha256_of(INPUT_FILE) if INPUT_FILE.is_file() else None

    source = load_and_validate_data(INPUT_FILE)
    inspect_data(source)
    register = build_risk_register(source)
    export_register(register, OUTPUT_FILE)
    paragraph = print_management_summary(register)
    SUMMARY_FILE.write_text(paragraph + "\n", encoding="utf-8")

    unchanged = sha256_of(INPUT_FILE) == fingerprint_before
    print(f"\nSource file integrity: {'UNCHANGED' if unchanged else 'CHANGED - INVESTIGATE'} "
          f"(SHA-256 {fingerprint_before[:12]}...)")
    print(f"Register exported to: {OUTPUT_FILE.name}")
    print(f"Summary exported to:  {SUMMARY_FILE.name}")


if __name__ == "__main__":
    try:
        main()
    except (FileNotFoundError, RiskDataError) as error:
        print(f"\nERROR: {error}")
        raise SystemExit(1)
