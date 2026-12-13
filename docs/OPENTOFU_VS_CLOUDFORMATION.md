# OpenTofu and CloudFormation

They are different tools. This repo implements the same logging baseline in both, separately.

| | CloudFormation | OpenTofu |
|---|---|---|
| Engine | AWS-managed stacks | Local or CI binary calling provider APIs |
| Language | YAML/JSON with intrinsic functions (`!Ref`, `!If`, `!FindInMap`) | HCL (`variable`, `locals`, `count`, `jsonencode`) |
| State | Held by AWS per stack | State file you manage |
| Inputs and logic | `Parameters`, `Mappings`, `Conditions` | `variable` with validation, `locals` maps, `count` and ternaries |
| Clouds | AWS only | Multi-provider (used here for AWS and GCP) |
| Validation here | cfn-lint, checkov, moto stack deployment | `tofu fmt`, checkov, HCL policy tests |
