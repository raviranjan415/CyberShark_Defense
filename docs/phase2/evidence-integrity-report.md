# CyberShark Defense — Evidence Integrity & Bounded Attack Graph Report

## 1. Read-Only DFIR Evidence Vault (`backend/dfir/evidence_service.py`, `backend/api/routers/evidence.py`)
- **Chunked Streaming Ingestion (`POST /api/v1/evidence/upload`):** Streams files in 64KB chunks directly to `data/evidence_vault/{org_id}/` up to a 100MB limit while calculating an incremental SHA-256 hash without loading entire blobs into memory.
- **Read-Only File Mode:** Stored vault files are locked read-only (`0o444` POSIX / Windows read-only attribute) after flush.
- **Expiring Download Links & Integrity Block (`POST /api/v1/evidence/{id}/access-link` & `GET /api/v1/evidence/download/{id}`):**
  - Mints HMAC/SHA-256 hashed one-time/bounded tokens (`maxDownloads`, `expiresInMinutes`).
  - Recomputes the stored artifact's SHA-256 on every download attempt; any mismatch or integrity corruption blocks download immediately (`403 Forbidden`) and flags custody tamper in the audit ledger.
  - Exceeding `maxDownloads` or using an expired/revoked token returns `403 Forbidden` / `409 Conflict`.
- **SHA-256 Hash-Chained Audit Ledger:** Verified via `GET /api/v1/audit/verify`, validating every chronological entry hash link (`sha256(prev_hash + canonical_payload)`).

## 2. Bounded O(V + E) Evidence Graph & Epistemic Rigor (`backend/dfir/graph_service.py`, `EvidenceGraphPage.tsx`)
- Enforces configurable bounded traversal (`maxNodes <= 500`, `maxEdges <= 1000`, `maxDepth <= 5`) returning `traversalMetrics` (`nodesVisited`, `edgesTraversed`, `renderedNodes`, `boundedTruncated`, `complexityBound: "O(V + E)"`, `computeMs`).
- Supports epistemic classification & annotations (`CONFIRMED_OBSERVATION`, `ANALYST_HYPOTHESIS`, `AI_INFERENCE`, `MISSING_INFORMATION`); server rejects `CONFIRMED_OBSERVATION` annotations lacking `evidenceIds` (`400 Bad Request`).
- UI (`EvidenceGraphPage.tsx`) adds canvas zoom/pan, arrow-key node stepping, chronological timeline stepping (`Prev`/`Next`), epistemic filtering, and JSON export.

## 3. Verification Evidence
- `tests/test_phase2_ir_dfir_graph_reports.py::test_phase2_streaming_evidence_vault_links_and_bounded_graph`: PASSED.
- `tests/test_stage4a_graph_incidents_soar.py` & `tests/test_dfir_soar_acceptance.py`: PASSED.
