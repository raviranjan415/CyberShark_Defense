# CyberShark Detection — Labelled Backtesting Guide (`POST /api/v1/detection-engine/rules/{id}/backtest`)

Before deploying any rule modification, submit a labelled dataset (`samples: [{event, isMalicious}]` + `proposedLogic`) to compute exact `tp`, `fp`, `fn`, `tn`, `precision`, `recall`, and `f1Score`. Never sacrifice recall merely to suppress alert volume.
