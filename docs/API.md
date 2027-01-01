# API contract (initial)
- GET `/api/v1/health` — health check.
- GET/POST `/api/v1/assets` — asset inventory (RBAC protected).
- POST `/api/v1/access-requests` — create JIT request.
- GET `/api/v1/access-requests` — list requests.
- POST `/api/v1/access-requests/{id}/decision` — approve/reject with self-approval prevention.
- POST intelligence `/v1/score` — explainable risk scoring.

Gateway, Vault, recording, session revocation, audit export and SIEM adapters are integration contracts to be implemented and validated against the bank's selected service versions.
