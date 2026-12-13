# Accepted scanner findings

`scripts/validate.py` fails if checkov reports anything outside this list.

| Location | Check | Reason |
|---|---|---|
| `aws/cloudformation/secure-baseline.yaml` | CKV_AWS_18, CKV_AWS_19 (skipped inline) | Central log bucket cannot log to itself; checkov cannot resolve `Fn::If` although both branches encrypt |
| `aws/opentofu_equivalent` | CKV_AWS_18, CKV_AWS_144, CKV2_AWS_62, CKV_AWS_338 (skipped inline) | Self-logging, cross-region replication and notifications out of scope; retention is environment-driven by design |
| `gcp/modules/storage` | CKV_GCP_62 (skipped inline) | Access logs need a separate bucket |
| `azure/bicep/defender.bicep` | CKV_AZURE_87 (x4) | False positive: the check expects every pricing resource to be the Key Vault plan; the Key Vault plan is set to Standard |
| `azure/bicep/defender.bicep` | CKV_AZURE_21, CKV_AZURE_22 | Checks look for a legacy property; alert email notifications are on via `alertNotifications` and role notifications |
