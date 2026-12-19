# AWS IAM Auditor

A serverless tool that audits an AWS account for identity and access risks — the #1 cause of cloud breaches — and emails a weekly report with AI-assisted, human-reviewed remediation advice.

## Why
Most cloud breaches start with identity: missing MFA, leaked or stale access keys, and over-privileged permissions. In a 2026 Fortinet survey of 1,163 security professionals, 77% ranked identity and access as their top cloud risk. This tool finds those problems automatically.

## What it checks
| Check | Severity |
|---|---|
| Console users without MFA | HIGH |
| Access keys older than 90 days | HIGH |
| Root user without MFA / with access keys | HIGH |
| Custom policies granting `"Action": "*"` on `"Resource": "*"` | HIGH |
| Access keys never used | MEDIUM |
| `AdministratorAccess` attached directly to a user | MEDIUM |
| Missing password policy / weak minimum length | MEDIUM / LOW |
| Console users inactive for 90+ days | MEDIUM |

## Architecture
```mermaid
flowchart LR
    EB[EventBridge<br/>every Monday] --> L[Lambda<br/>iam-auditor]
    L -->|read-only API calls| IAM[(AWS IAM)]
    L -.->|optional| BR[Amazon Bedrock<br/>AI explanations]
    L --> SNS[SNS topic] --> E[Email report]
```

## Security design decisions
- **Least privilege:** the Lambda role allows only the 10 read-only IAM actions the code actually calls, publishing to one SNS topic, and invoking Bedrock. It cannot modify anything. The first deployed run completed with **zero permission errors**, confirming the policy was exactly right ([`infra/auditor-policy.json`](infra/auditor-policy.json)).
- **No long-lived credentials:** local runs use short-lived credentials from `aws login`; Lambda uses its execution role. No access keys exist anywhere in this project.
- **Data minimization:** access key IDs are masked (`AKIA...1234`) in every report and in anything sent to the AI model.
- **Human in the loop:** the AI only suggests fixes; nothing is changed automatically. The prompt treats account data as untrusted input (resource names could contain prompt-injection text), and model output is never executed.
- **Resilient design:** if one check fails (for example, a missing permission), it is reported as an `ERROR` finding and the rest of the audit still runs. If Bedrock is unavailable, the report is still delivered.

## Validated detection
Every check was tested by **planting the exact misconfiguration**, confirming the tool caught it, then cleaning up. Below, a deliberately dangerous policy (`"Action": "*"` on `"Resource": "*"`) is created, detected as HIGH, deleted, and the audit re-run:

![Planted wildcard policy detected, then removed](docs/images/planted-test-and-before.png)

Other planted tests (results from my terminal):

```
# Test user with a console password but no MFA, plus an unused access key
[HIGH] user_without_mfa -> test-audit-user: User can log into the console but has no MFA device
[MEDIUM] unused_access_key -> test-audit-user / AKIA...PV7U: Access key has never been used - delete it if not needed

# After cleanup
Found 0 issue(s)
```

The MFA check was also refined to remove false positives: a test user with **no** console password is correctly **not** flagged, because it cannot use console MFA.

## Results on my own account
| Run | Findings | Action taken |
|---|---|---|
| First audit | 2 | Found no password policy and `AdministratorAccess` attached directly to my admin user (see the last run in the screenshot above) |
| Fix 1 | 1 | Set a password policy: 14+ characters, mixed character types, reuse prevention |
| Fix 2 | 0 | Moved admin rights into an `Admins` group (CIS AWS Foundations Benchmark: permissions only through groups) |

**After both fixes — account clean:**

![After: no issues found](docs/images/after.png)

## Running in AWS
Deployed as a Lambda function, triggered every Monday by EventBridge. First test invocation — status 200, all six checks ran with zero errors:

![Lambda test run](docs/images/lambda-run.png)

The report arrives by email through SNS — including the AI suggestion when enabled:

<img src="docs/images/email.png" alt="Emailed audit report with AI suggestion" width="420">

## AI explanations (Amazon Bedrock)
With `--ai` (or `USE_AI=true` in Lambda), each HIGH/MEDIUM finding gets a plain-English explanation from Amazon Nova Micro:

![AI suggestion](docs/images/ai-suggestion.png)

**Human review in action:** the model's advice was mostly right but said to "assign the role to the user." That is not how IAM works — users *assume* roles to get temporary credentials. This is exactly why the tool only suggests and never acts.

## What I learned
- **Least privilege is built from the code.** I wrote the Lambda's IAM policy from the exact API calls my checks make — and the zero-error first run proved it.
- **Test your detectors.** A scanner reporting "0 issues" is only trustworthy once you have seen it catch a planted problem.
- **AI needs a human reviewer.** The model's imprecise IAM advice above is a small example of why automated remediation needs a person in the loop.
- **Git never forgets.** Deleting a value in a new commit does not remove it from history, so secrets must never be committed at all.

## Run it locally
```bash
pip install -r requirements.txt
aws login --profile <your-profile>
python3 main.py --profile <your-profile>          # add --ai for Bedrock explanations
```

The command exits with code `1` when HIGH findings exist, so it can gate a CI pipeline.

## Next steps
- Replace standing admin access with an MFA-protected role that admins assume for temporary credentials
- Scan multiple accounts with AWS Organizations
- Detect unused permissions with IAM Access Analyzer
- Run in a CI pipeline that fails on HIGH findings

## Tech
Python · boto3 · AWS Lambda · Amazon EventBridge · Amazon SNS · Amazon Bedrock (Nova Micro) · IAM

---
Built by Tapfuma Mukwazhi · CompTIA Security+
