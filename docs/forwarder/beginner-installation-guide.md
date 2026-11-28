# CyberShark Forwarder — Beginner Installation Guide

1. **Select OS & Profile** in the Forwarder Onboarding Center (`GET /api/v1/forwarders/onboarding/profiles`).
2. **Generate Enrollment Package** (`POST /api/v1/forwarders/onboarding/package`) to obtain a one-time `CSDS-ENROLL-...` token.
3. **Run the Forwarder**:
   - Windows: `python -m cybershark_forwarder.forwarder --server https://<gateway>:8080 --token <TOKEN> --profile basic --mode production`
   - Linux: `python3 -m cybershark_forwarder.forwarder --server https://<gateway>:8080 --token <TOKEN> --profile basic --mode production`
4. **Verify Connection** (`POST /api/v1/forwarders/{id}/test-connection`): Confirms active heartbeat and real stored events.
