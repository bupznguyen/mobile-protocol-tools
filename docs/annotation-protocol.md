# Public Annotation Protocol — Client–Server Trust Boundary Classification

## Purpose

This document defines the fixed coding rules used by Thien Menh Research to classify every evaluated server-visible protocol action into one of three mutually exclusive categories so that independent researchers can re-score released trace fragments and measure inter-rater reliability.

## Unit of Analysis

Each annotated record corresponds to a single `(build_id, msg_id, action_category)` tuple paired with:
1. Static bundle reference (direction `C2S` / `S2C` / `bidirectional`, recovered field list).
2. Sanitized runtime trace fragment (baseline vs. differential probe, timestamps, and post-relogin state verification).
3. Assigned trust label and explicit decision rule citation.

## Label Definitions & Decision Rules

| Label | Code | Required Evidence |
| :--- | :--- | :--- |
| **Server-Authoritative** | `SA` | One or more of: (a) server returns an explicit error/rejection code; (b) server silently drops an unauthorized or out-of-state request with zero persistent state change across a full session reconnect; (c) client-side state mutation reverts to the authoritative server value upon relogin or resynchronization push. |
| **Client-Authoritative** | `CA` | Controlled differential probe causes a persistent, server-confirmed state change (verified after clean reconnect/relogin) that contradicts server-side eligibility, balance, or entitlement invariants. |
| **Ambiguous** | `AM` | Evidence is inconclusive: e.g., capture window closed before server acknowledgment, transport disconnected prior to state check, intermittent rate-limiting prevented replay verification, or server response lacked observable state confirmation. |

## Tie-Breaking & Conservative Default

Whenever an action produces no explicit error response *and* post-relogin state verification was not completed within the capture window, annotators **must** assign `AM` (`ambiguous`), never `SA` or `CA`.

## Re-Annotation & Agreement Plan

- **Single-annotator blind re-test (14-day washout)**: A prespecified subset of annotated trace fragments is shuffled, stripped of first-pass labels, and re-scored after a 14-day washout period to quantify intra-rater stability (Cohen's κ and raw percent agreement).
- **Multi-rater extension**: When external reviewers replicate scoring using this protocol, agreement is reported using Cohen's κ (two raters) or Krippendorff's α (three or more raters) prior to adjudication, alongside a confusion matrix of recurring disagreements.
- **Pre-registered schema-coverage metrics**: Static recovery rates (unique C2S/S2C message IDs, non-empty field coverage, and matched handler rates) are computed deterministically by `scripts/bundle/extract_bundle_schemas.py` prior to differential labeling so that protocol scope cannot be cherry-picked post hoc.
