# Module 2 — Assessment Comparison Engine Specification

## 1. Purpose
The Assessment Comparison Engine (`server/v12_intelligence.ts::compareAssessments`, `GET /api/v12/compare`, `src/components/AssessmentCompareView.tsx`) compares any two assessments (`baseline_id` vs `target_id`) across vulnerability volume, severity shifts, CVSS 4.0 metrics, OWASP/CWE distributions, and remediation progress.

## 2. Deterministic 2-Tier Structural Matching Algorithm
AuditPro **never** classifies findings as resolved or recurring based solely on `title` strings, because titles frequently change across scanner engines or analyst rewrites. Instead, `compareAssessments()` performs two deterministic structural SHA-256 matching passes:

1. **Tier 1 — Exact Structural Match (`Tier1_ExactLocation`)**:
   - Key: `SHA-256(UPPER(cwe_id) + "|" + LOWER(TRIM(affected_location)) + "|" + LOWER(TRIM(affected_parameter)) + "|" + LOWER(TRIM(category)))[:20]`
   - Matches findings occurring at the exact same file path / endpoint, parameter, weakness class (`CWE`), and category regardless of title wording.
2. **Tier 2 — Normalized Leaf Match (`Tier2_CWE_Artifact_Param`)**:
   - Extracts the URL pathname (stripping scheme/host/trailing slashes) or file basename (`normalizeLocationLeaf`).
   - Key: `SHA-256(UPPER(cwe_id) + "|" + leaf_location + "|" + LOWER(TRIM(affected_parameter)) + "|" + LOWER(TRIM(category)))[:20]`
   - Preserves identity across host/environment moves (e.g., `/lab/vulnerable/ping` vs `http://127.0.0.1:3000/lab/vulnerable/ping`).

Matched pairs are evaluated one-to-one without reuse (`matchedBaseIds`, `matchedTargIds`).

## 3. Outcome Classification
- **Resolved Findings**:
  - Baseline findings with no structural match in target assessment (`Not detected in target assessment`), OR
  - Structurally matched pairs whose target finding transitioned to `Fixed` or `Retested` while baseline was unfixed.
- **Recurring Findings**:
  - Structurally matched pairs remaining unfixed in the target assessment, reporting `matchTier` (`Tier1_ExactLocation` or `Tier2_CWE_Artifact_Param`), `baseline_cvss`, `target_cvss`, and `cvssDelta`.
- **Newly Discovered Findings**:
  - Target assessment findings with no structural match in the baseline assessment.

## 4. Comparison Dimensions Returned
- Side-by-side counts for Total, Critical, High, Medium, Low, Informational, Mean CVSS, Max CVSS, and Remediation % with signed numeric deltas.
- Full `owaspDeltas` and `cweDeltas` arrays computing `target - baseline` per category/CWE.
