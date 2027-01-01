# Threat model summary
Assets: privileged identities, secrets, target systems, session recordings, approval evidence, audit chain.
Threats: credential theft, session hijack, insider misuse, self-approval, gateway compromise, recording deletion, lateral movement, API abuse, supply-chain compromise, denial of service.
Controls: MFA, short-lived credentials, least privilege, network segmentation, JIT dual control, independent immutable evidence, workload identity, patching, monitoring, fail-closed authorization and tested recovery.
Residual risks: compromised IdP/CA/Vault, endpoint compromise, protocol-specific bypasses, malicious privileged operators and misconfigured target-side accounts. Address through independent controls and regular red-team testing.
