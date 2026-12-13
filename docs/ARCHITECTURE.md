# Architecture

```mermaid
graph TD
  subgraph Prevent
    SCP[AWS SCP guardrails] --- AZP[Azure Policy] --- GCPIAM[GCP least-privilege IAM]
    CFN[CloudFormation baseline + security services] --- TOFU[OpenTofu AWS + GCP modules] --- BICEP[Bicep: policy + Defender]
  end
  subgraph Identity
    JML[PowerShell JML over SCIM] --> REV[Access review] --> JIT[Just-in-time privileged access]
  end
  subgraph Detect
    FW[Firewall rule analysis] --- FLOW[VPC flow-log detections] --- SIGMA[Sigma to Sentinel KQL] --- STIX[STIX 2.1 threat intel]
  end
  Prevent --> GRC[Control catalogue: NIST CSF 2.0, ISO 27001:2022, Essential Eight]
  Identity --> GRC
  Detect --> GRC
  GRC --> REPORT[Compliance report generated from passing tests]
```

| Module | Capability | Tools |
|---|---|---|
| `aws/` | Multi-account design (6 OUs), 7 SCPs with an offline evaluator, CloudFormation logging baseline (parameters, mappings, conditions, outputs), CloudFormation security services (GuardDuty, Security Hub FSBP, Config rules, WAFv2, Cognito MFA, Identity Center permission set), OpenTofu equivalent | CloudFormation, OpenTofu, cfn-lint, checkov, moto, boto3 |
| `gcp/` | Reusable OpenTofu modules: private VPC with flow logs, IAP-only SSH, custom read-only role, locked-down bucket | OpenTofu, checkov, python-hcl2 |
| `azure/` | 7 Azure Policy definitions and assignments, Defender for Cloud plans, security contacts, continuous export; offline policy evaluator | Bicep, Azure Policy, checkov |
| `identity/` | Joiner-mover-leaver, access review, just-in-time privileged access with segregation of duties, JSON audit log | PowerShell 7, SCIM 2.0, FastAPI |
| `network/` | Zone-based firewall rule analysis (shadowed, redundant, any-any, internet admin ports), IP plan and tier-flow validation, VPC flow-log detections | Python, ipaddress |
| `detection/` | 8 Sigma rules mapped to MITRE ATT&CK, converted to Sentinel KQL; STIX 2.1 indicators matched to flow and DNS logs | pySigma, Kusto backend, stix2 |
| `grc/` | 12 controls mapped to NIST CSF 2.0, ISO/IEC 27001:2022 Annex A and Essential Eight, each proven by named tests | Python, JUnit evidence |
