# Bank PAM R1–R7

Bank Privileged Access Management and Secure Jump Gateway platform.

## Scope
- R1 Identity and access governance: OIDC/Keycloak integration, roles, MFA enforcement hooks.
- R2 Gateway orchestration: SSH certificate workflow, Guacamole connection provisioning, target inventory.
- R3 Vault integration: secret references and dynamic credential lease interfaces; no plaintext secrets in PostgreSQL.
- R4 JIT access: request, dual-control approval, grant expiry and revocation.
- R5 Session/audit: session metadata, event ingestion, recording references, tamper-evident audit hash chain.
- R6 Intelligence: explainable baseline anomaly scoring API.
- R7 Operations: health endpoints, audit exports, backup/restore and systemd deployment templates.

## Important production boundary
This repository is a production-oriented implementation baseline, not a certification that an unconfigured installation is production-safe. Before live banking use, complete the bank-specific integration checklist in `docs/PRODUCTION_READINESS.md`, perform independent penetration testing, validate fail-closed behavior, and obtain change/security approval.

## Stack
- Backend: Java 21, Spring Boot 3, Spring Security OAuth2 Resource Server, Flyway, PostgreSQL.
- Frontend: React + TypeScript + Vite.
- Intelligence: Python FastAPI.
- Gateways: OpenSSH certificates and Apache Guacamole (external hardened services).
- Secrets: HashiCorp Vault (external service).
- Identity: Keycloak backed by AD/LDAP (external service).
- Deployment: Linux systemd + Nginx. No Docker dependency.

## Local development
Backend:
```bash
cd backend
mvn spring-boot:run
```
Frontend:
```bash
cd frontend
npm install
npm run dev
```
AI service:
```bash
cd intelligence
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8091
```

## Required environment
See `.env.example`. Do not commit secrets. Use a dedicated secret manager in every non-development environment.

## Security design rules
1. No direct user-to-target network route; only gateway subnets may reach managed targets.
2. All privileged access requires a valid identity token, MFA claim, policy decision and (where required) approved JIT grant.
3. Approval requester cannot approve their own request.
4. Grants are time-bound and revalidated at session start.
5. Secret values are retrieved just-in-time from Vault and never returned to the browser.
6. Session recordings are stored outside the application database; database stores opaque object references and hashes.
7. Audit events are append-only at application level and hash chained. Export to independently administered immutable/WORM storage.
8. AI scores are advisory. They cannot autonomously grant privileged access or perform destructive response actions.
