# Resource Optimization Before-and-After Comparison

| Metric | Before (Dev / Unstripped Baseline) | After (Clean Production Release Build) | Delta / Evidence Notes |
|---|---|---|---|
| Source / Tree Size (excl. `.git`, `venv`, `node_modules`) | `163.17 MB` (`822` files) | `7.05 MB` (`503` files) | **-95.7%** (stripped DBs, tests, mocks, audit archives, dev logs) |
| Clean Customer Release Archive (`ZIP`) | N/A | `1.98 MB` (`2,079,176` bytes) | SHA-256: `fc544cbc20185029f516f8a4796ecde9970aa710d9cfa7f5c0d53fba7fbe2c88` |
| Production Python Runtime Dependencies | 20 packages (mixed with `pytest`, `pyotp`, `APScheduler`, `pySigma`) | `17` packages (`requirements-dev.txt` separated) | Removed 4 unused/test-only deps (`pytest`/`pyotp` isolated to dev) |
| Frontend Bundle Mock Leakage (`dist/*.js`) | `dist\assets\index-Cap7X-tY.js` embedded mock strings | `0` mock files (`after_dist_mock_hits = []`) | Rebuilt `dist/` inside clean release tree cleanly |
| Application Process RAM (`Idle` -> `Active`) | Dev ASGI reloader `319.58 MB` + Vite UI `241.94 MB` | Clean single-process `run_local.py`: Idle `133.21 MB` -> Active `140.78 MB` | Eliminates Vite dev server & reloader process overhead in production |
| Forwarder Endpoint Footprint (`RSS` & `CPU`) | - (unmeasured prior to QA) | Idle `43.32 MB` -> Active `44.89 MB` (`5.6%` burst CPU) | Lightweight endpoint agent (<45 MB total process RSS) |
| Network Wire Efficiency (100 batched events) | `43,300 B` raw JSON payload | `5,211 B` compressed wire payload | **88.0% reduction** (`0.12` wire/raw ratio) |
| Startup Time (Fresh Boot / Restart) | - | Cold `2.84 s` / Restart `2.32 s` | Single-command `run_local.py` ready cleanly |
