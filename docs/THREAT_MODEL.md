# Threat model (STRIDE) for a multi-account cloud estate

| Threat | Example | Control in this repo | Evidence |
|---|---|---|---|
| Spoofing | Stolen password used for console sign-in | MFA on role assumption and Cognito; root user denied by SCP; root sign-in detection | C01, C02, `aws_root_console_login` |
| Tampering | Attacker opens SSH to the internet | Azure Policy denies internet SSH/RDP NSG rules; GCP IAP-only SSH; firewall analyser flags it; NSG change detection | C08, C11, `azure_nsg_rule_modified` |
| Repudiation | Admin denies granting themselves access | JIT grants need a different approver and a justification, and are audit logged | C10 |
| Information disclosure | Public bucket or plaintext transfer | Public access blocks, TLS-only policies, KMS, GCS public access prevention | C03 |
| Denial of service | Request flood on a public API | WAF rate-based rule and AWS managed rule groups | C05 |
| Elevation of privilege | Long-lived admin rights or self-granted Owner | JIT expiry, access review, SCP ban on IAM users and keys, role-assignment detection | C01, C09, C10, `azure_privileged_role_assignment` |
| Defence evasion (ATT&CK) | Stopping CloudTrail, deleting diagnostic settings or GuardDuty | SCP protection of security services plus a detection for each action | C01, C06 |
