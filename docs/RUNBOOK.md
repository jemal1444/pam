# Operations runbook

## Install
1. Create dedicated `bankpam` Linux service account.
2. Install Java 21, Maven (build only), Node.js LTS (build only), Python 3.11+, PostgreSQL and Nginx.
3. Create PostgreSQL database and restricted application role; apply Flyway migrations through the application.
4. Configure Keycloak realm/client, roles and MFA.
5. Configure Vault policies and workload authentication.
6. Build backend: `cd backend && mvn clean package`.
7. Build frontend: `cd frontend && npm ci && npm run build`.
8. Install artifacts under `/opt/bank-pam`; configure `/etc/bank-pam/bank-pam.env` with mode 0600.
9. Install systemd units and Nginx configuration; validate with `nginx -t`.
10. Enable services and verify health endpoints.

## Incident response
- Revoke the user's Keycloak sessions and PAM grants.
- Terminate active gateway sessions using gateway-native administrative controls.
- Revoke/expire SSH certificates and rotate impacted credentials in Vault.
- Preserve session recordings and audit evidence.
- Correlate PAM, AD, endpoint, firewall and SIEM events.
- Open an incident in the bank's approved incident-management system.

## Backup
Back up PostgreSQL with PITR, Vault according to its supported seal/storage procedure, Keycloak configuration, Nginx/systemd configuration and recording object storage. Test restoration quarterly.
