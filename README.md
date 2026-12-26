# AWS IAM Policy Linter

[![CI](https://github.com/GarciaVillenaLuis/aws-iam-least-privilege-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/GarciaVillenaLuis/aws-iam-least-privilege-auditor/actions/workflows/ci.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> Least privilege, checked before the policy ships: an offline linter for IAM policy JSON.

Reviews AWS IAM policy documents offline and flags the patterns that hurt in
audits: wildcard actions/resources, privilege-escalation paths, missing MFA
conditions and overly broad trust. It can also draft a tightened remediation
policy. Built for IAM governance and access reviews, where the evidence is the
policy document itself.

## Quick start

```bash
git clone https://github.com/GarciaVillenaLuis/aws-iam-least-privilege-auditor.git
cd aws-iam-least-privilege-auditor
python3 iam_auditor.py --policy samples/ --format table
python3 iam_auditor.py --policy policy.json --remediate --fail-on-critical
```

## How it works

- `iam_auditor.py` — standard-library analysis of policy JSON (no AWS SDK, no
  credentials, no network). Samples include vulnerable and hardened policies;
  tests cover the detection rules.

## Limitations — read before relying on it

- **Offline document linter**: it does not connect to AWS, enumerate accounts
  or evaluate effective permissions across SCPs, boundaries and session policies.
- Findings are review aids, not proof of exploitability; a human still decides.

## Author

**Luis García Villena** — Security Transformation Analyst at Accenture, focused on
cybersecurity GRC and transformation (ISO 27001, NIST CSF 2.0, DORA, IAM,
third-party risk and cloud security). [LinkedIn](https://www.linkedin.com/in/luis-garcia-villena/)

Personal project, built and maintained outside work. No client or employer material.
Licensed under the [Apache License 2.0](LICENSE).
