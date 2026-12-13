# Multi-Cloud Security Governance Platform

A local-first cloud-security engineering portfolio platform covering preventive guardrails, identity governance, network security, detection engineering and compliance evidence across AWS, Azure and Google Cloud.

> **Scope:** This repository contains reference infrastructure, offline policy evaluators, mocks and automated tests. It does not deploy to a real cloud account or operate vendor security products. Compliance mappings are an engineering self-assessment, not an audit, certification or legal opinion.

## Security capabilities

| Domain | What is implemented |
|---|---|
| AWS governance | Multi-account organizational design, SCP examples, CloudFormation baselines and OpenTofu equivalents |
| Azure governance | Bicep policy definitions/assignments and Defender configuration artifacts |
| GCP governance | Reusable OpenTofu network, storage and IAM modules |
| Identity | JML automation, SCIM mock, access review and JIT privileged-access patterns |
| Network security | Firewall-rule analysis, segmentation checks and flow-log detections |
| Detection engineering | Sigma rules, Sentinel KQL conversion and STIX 2.1 indicator handling |
| GRC | Control catalogue mapped to NIST CSF 2.0, ISO/IEC 27001:2022 Annex A and Essential Eight |
| Validation | cfn-lint, Checkov, OpenTofu formatting, Bicep compilation and pytest suites |

## Architecture

```mermaid
graph TD
  subgraph Preventive_Guardrails
    AWS[AWS SCP / CloudFormation / OpenTofu]
    AZ[Azure Policy / Bicep]
    GCP[GCP IAM / OpenTofu]
  end
  subgraph Identity_and_Network
    JML[JML + SCIM] --> REVIEW[Access review / JIT]
    FW[Firewall and segmentation analysis]
  end
  subgraph Detection
    SIGMA[Sigma to Sentinel KQL]
    STIX[STIX threat-intelligence matching]
  end
  AWS --> GRC[Control catalogue and evidence]
  AZ --> GRC
  GCP --> GRC
  REVIEW --> GRC
  FW --> GRC
  SIGMA --> GRC
  STIX --> GRC
  GRC --> REPORT[Generated compliance self-assessment]
```

## Quick start

Requirements: Python 3.11+, OpenTofu, Bicep CLI and PowerShell 7 (`pwsh`) on `PATH`.

```bash
python -m venv .venv
source .venv/Scripts/activate   # Windows Git Bash
# source .venv/bin/activate    # Linux/macOS
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python scripts/validate.py
```

The validator runs infrastructure linting/scanning and module test suites, generates derived policy artifacts, and rebuilds `evidence/` plus `docs/COMPLIANCE_REPORT.md`. Some checks intentionally compare scanner findings against the accepted set in [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md); inspect the register rather than treating a passing accepted-set check as proof that every configuration is production-ready.

## Repository layout

```text
aws/             CloudFormation, OpenTofu, SCP examples and tests
azure/           Bicep policy and Defender artifacts
gcp/             OpenTofu modules and tests
identity/        PowerShell JML, SCIM mock and JIT patterns
network/         firewall, segmentation and flow-log analysis
detection/       Sigma rules, KQL conversion and STIX matching
grc/             control catalogue and compliance report generator
docs/            architecture, threat model, risk register and mappings
evidence/        generated test and validation evidence
scripts/         cross-domain validation entry point
```

## Supplied validation evidence

The included evidence dated 13 December 2026 records 18 validation steps, 67 pytest tests and 12 of 12 control-evidence checks passing. It also records accepted Checkov findings for some reference templates. This is historical run evidence supplied with the archive; re-run the validator to establish the status of your current environment.

## Explicit limitations

- No real AWS, Azure or GCP deployment has been performed.
- OpenTofu `validate` / `plan` against downloaded providers is not part of the supplied validation evidence.
- SCP, Azure Policy and related offline evaluators implement documented subsets, not the complete vendor policy engines.
- The identity provider is a local SCIM mock; vendor products such as SailPoint, Okta, Palo Alto and CrowdStrike are not operated.
- The firewall analyzer evaluates exported rule sets; it does not configure network appliances.
- Compliance mappings and evidence are self-assessed engineering artifacts, not independent assurance.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md) and [`docs/COMPLIANCE_REPORT.md`](docs/COMPLIANCE_REPORT.md).
