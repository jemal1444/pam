# Security test cases
1. Unauthenticated API call returns 401.
2. User without PAM_ASSET_ADMIN cannot create assets.
3. User without PAM_APPROVER cannot decide requests.
4. Requester attempting self-approval receives 403.
5. Expired grants cannot create sessions (gateway integration test required).
6. Direct user VLAN connection to target SSH/RDP ports is blocked by firewall.
7. Vault outage results in no credential release.
8. Recording storage outage prevents privileged session start where recording is mandatory.
9. Secret values never appear in API responses or application logs.
10. Audit export hash verification detects modification.
11. OIDC invalid issuer/audience/signature is rejected.
12. Role removal invalidates subsequent access decisions.
