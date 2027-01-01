# Production readiness and bank-specific integration checklist

## Must be completed before production
- [ ] Deploy Keycloak in HA; connect to AD using LDAPS and a dedicated read-only bind identity.
- [ ] Configure OIDC issuer, audience, scopes and claim-to-role mapping. Enforce MFA at Keycloak authentication flow.
- [ ] Replace in-memory sample asset/access-request controller storage with repository-backed service implementation and enforce DB transactions.
- [ ] Configure PostgreSQL HA, encryption, backups, PITR, monitoring and least-privilege database roles.
- [ ] Configure Vault HA, auto-unseal, audit devices, TLS, policies and workload identity. No root token in application configuration.
- [ ] Configure OpenSSH CA signing service with offline-protected CA key, short certificate TTL, principal restrictions and revocation strategy.
- [ ] Configure Guacamole authentication extension, connection authorization, recording path and recording integrity verification.
- [ ] Ensure gateway nodes are the only systems allowed to reach target management ports. Block direct admin workstation-to-target paths.
- [ ] Implement protocol-specific policy adapters for SSH, RDP, database, Kubernetes and web administration.
- [ ] Configure recording object storage with immutable retention/WORM, encryption, access separation and capacity alerts.
- [ ] Configure SIEM forwarding with TLS, source identity, event schema and delivery monitoring.
- [ ] Integrate change/ticket system and validate ticket status before granting privileged sessions.
- [ ] Configure clock synchronization from approved bank NTP sources.
- [ ] Run SAST, dependency/SBOM scans, DAST, penetration tests, threat modeling and disaster-recovery exercises.
- [ ] Validate fail-closed behavior for IdP, policy engine, Vault, database and recording-storage outages.
- [ ] Obtain security, infrastructure, risk, audit and change-management sign-offs.

## Important implementation notes
The current asset and access request API classes contain in-memory demonstration repositories to make the API contract easy to inspect. They are not suitable for multi-node production. Replace them with JPA repositories and transactional services before production. The Flyway schema is the durable target model.

The AI service is a transparent heuristic example only. Train and validate a bank-specific model using governed, minimized and labeled data; monitor drift and false positives/negatives. AI must remain advisory and must never grant access.

## Network policy baseline
- User VLAN -> PAM portal: HTTPS only.
- PAM control plane -> Keycloak: HTTPS/OIDC.
- PAM control plane -> Vault: HTTPS/mTLS or workload identity.
- SSH gateway -> managed Linux targets: TCP/22 only where approved.
- RDP gateway -> managed Windows targets: TCP/3389 only where approved.
- Guacamole client -> gateway: HTTPS only.
- Admin workstation -> target management ports: DENY.
- Gateway -> targets: default deny, allow-list per asset and protocol.
- PAM services -> SIEM: authenticated TLS.
- Recording node -> object storage: authenticated TLS, write-only where feasible.

## R1–R7 acceptance criteria
R1: MFA enforced; role mapping tested; unauthorized scopes rejected.
R2: direct route blocked; only allow-listed targets reachable; session gateway records session identifiers.
R3: no plaintext secrets in DB, logs or browser; Vault lease and rotation tested.
R4: requester cannot self-approve; grants expire and are revocable; ticket validation works.
R5: session evidence retained; recording hash verified; audit export independently stored.
R6: anomaly score is explainable; thresholds calibrated; no autonomous authorization.
R7: restore test passes; HA failover measured; monitoring and operational runbooks approved.
