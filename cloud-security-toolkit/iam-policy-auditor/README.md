# AWS IAM Policy Auditor

A small **offline, read-only** Python utility that scans a local AWS IAM policy JSON document for high-risk patterns. It needs no AWS account, credentials, network access, third-party packages, or elevated privileges.

## Checks

- `Allow` with `Action: "*"` (critical)
- `Allow` with service-wide action wildcards such as `s3:*` (high)
- `Allow` with `Resource: "*"` (high)
- `Allow` with wildcard `Principal` (critical)
- `NotAction` / `NotResource` constructs (review warning)
- Invalid or missing `Effect` values (error)

The checks are deliberately heuristic: they identify patterns for human review, not a complete IAM authorization evaluation.

## Requirements

- Python 3.9+
- Standard library only

## Usage

From this directory:

```bash
python iam_policy_auditor.py sample-policy.json
python iam_policy_auditor.py sample-policy.json --json
python -m unittest -v
```

The sample is intentionally unsafe training data. A non-zero exit code indicates a high/critical/error finding (1), or an input/parse error (2). Informational/warning-only results return 0.

## Example finding

```text
[CRITICAL] statement 1: WILDCARD_ACTION — Allow statement grants Action '*'
[HIGH] statement 1: WILDCARD_RESOURCE — Allow statement applies to Resource '*'
[CRITICAL] statement 2: PUBLIC_PRINCIPAL — Allow statement has a wildcard principal
```

## Limitations

- Does not call AWS APIs, assume roles, inspect attached policies, permission boundaries, SCPs, session policies, resource policies, or identity context.
- Does not resolve policy variables, conditions, wildcards, service authorization semantics, or effective permissions.
- Does not prove that a policy is exploitable or publicly reachable; wildcard principals can be constrained by conditions and service-specific trust semantics.
- Does not rewrite, deploy, attach, detach, or modify policies.
- A clean result is not proof of least privilege or compliance.

## Responsible use

Use only with policy documents you own or are authorized to review. Treat policy files as sensitive: do not commit real account identifiers, customer data, or internal resource names. Review each finding against the full AWS authorization context before changing production permissions.
