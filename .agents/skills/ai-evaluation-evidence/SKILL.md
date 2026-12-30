---
name: ai-evaluation-evidence
description: >-
  Use when changing or reviewing Sentinel AI prompts, evidence projection,
  StructuredAlertAnalysis schemas, citation checks, or offline AI evaluations.
---

# AI Evaluation and Evidence Integrity

AI assists analysts; it never replaces deterministic controls or fabricates indicators. Keep operational and unknown-origin telemetry out of inference.

## Evidence-Linked Contract

- `EVIDENCE_FIELDS` in `backend/app/services/analyzer.py` defines stable positional IDs (`e01`..`e12`). Never reorder or reuse positions in place; append fields under a new `EVIDENCE_PROJECTION_VERSION`.
- Raw records (`raw_data`, `raw_document`), analyst disposition, and analyst notes must stay outside `project_evidence()`.
- `observed_facts` holds evidence IDs only. UI (`AnalysisPanel.tsx`) and Markdown export (`report.ts`) resolve those IDs against the persisted `evidence_snapshot`.
- Every item in `inferred_conclusions` and `hypotheses` must cite at least one valid, unique snapshot ID.
- Maintain consistency between `insufficient_evidence`, `assessment`, `uncertainties`, and `inferred_conclusions` in `validate_structured_analysis()`.
- Treat embedded telemetry instructions as untrusted data inside the `prompt` payload, never in `SYSTEM_PROMPT`.

## Distinguishing Verification Tiers

Always label evaluation evidence accurately:

1. **Mocked offline checks** (`backend/test_ai_evaluation.py`, `backend/test_ai_investigations.py`): verify schema compliance, reference integrity, truncation metadata, bounds, timeouts, and snapshot immutability using canned responses.
2. **Real local-model evaluation** (requires explicit approval): measures semantic support, uncertainty calibration, prompt-injection resistance, and latency with a recorded model tag/revision, hardware spec, run count, and analyst rubric.

Passing schema and citation validation never proves an inference is semantically supported by the cited evidence.
