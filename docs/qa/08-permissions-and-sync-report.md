# Permissions, Org Locks, WebSocket Sync & Delta Rollback Report (B10-B12)

- **Temporary Access Grant (`B10`):** `POST /api/v1/users/BETA_L2_A/temporary-access` returned `HTTP 201`.
- **Live Enforcement & Org Locks (`B10`/`B12`):** Denying `SEARCH` immediately returned `HTTP 403` on `POST /api/v1/search/query`. Org policy restriction blocked unauthorized grant (`test_wave_a_delta_rollback_and_org_policy_lock`).
- **Delta Per-Permission Rollback (`B12`):** Rolling back `VIEW_PROVENANCE` removed ONLY `VIEW_PROVENANCE` (`True`), preserved baseline `THREAT_HUNTING` (`True`), and preserved the separate `SEARCH` deny (`True`). Role default reset restored `SEARCH` (`HTTP 200`).
- **WebSocket Real-Time Permission Sync (`B11` Backend/WS vs Browser Blocked):** Real WebSocket connection `ws://127.0.0.1:18080/ws` received `['audit_event', 'permissions_updated']` (`ws_permissions_updated_received=True`, `VIEW_AUDIT` present in payload). Two-browser live Chrome DevTools DOM click verification (`B11`) is recorded **BLOCKED** due to host Chrome `DevToolsActivePort` not enabled.
