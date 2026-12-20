# AWS Attack Path Agent

A read-only security assessment that runs in your own AWS account. It runs Prowler, reads every active GuardDuty, Security Hub, Inspector and IAM Access Analyzer finding, simulates every role's permissions, and uses a Strands agent on Amazon Bedrock (Claude Opus with extended thinking) to link findings into attack paths. For example: public ALB → EC2 with IMDSv1 → instance role with `ssm:SendCommand *` → every instance → database credentials in user data.

The output is one self-contained HTML report in your S3 bucket, plus an email when it is ready.

## Run it

Open **AWS CloudShell** in the account and Region you want to assess, then run:

```bash
git clone https://github.com/tiwarivikas/aws-attackpath-agent && cd aws-attackpath-agent && ./deploy.sh
```

The script asks for:

| Question | Default |
|---|---|
| Is this the right account? | shows account, alias, Region, your role |
| Email for the report | – |
| Schedule | once / daily / weekly (Sun) / monthly (1st) |
| Time zone and hour | Asia/Kolkata, 02:00 |
| Pull the latest prompt from GitHub before each scan? | no (links to the prompt to review) |
| Bedrock model | newest Opus inference profile found |
| Regions | `auto` = enabled Regions that have resources |
| Network | default VPC public subnets |

The scan then runs on Fargate. **You can close CloudShell** as soon as the script prints the report location. The scan takes 1 to 4 hours. The task stops by itself when the report is uploaded, and a hard time limit (`MaxRuntimeMinutes`, default 240) stops it in any case.

Confirm the "AWS Notification - Subscription Confirmation" email once, or the report email will not arrive.

## Run it again or change it

Run `./deploy.sh` again. It finds the existing stack and offers to:

1. Use the existing deployment and run a scan now
2. Reconfigure email, schedule or prompt updates (no rebuild)
3. Update the scanner code from this folder and reconfigure

To remove everything except the reports: `./destroy.sh`. To delete the reports too: `./destroy.sh --delete-reports`.

## What gets created

One CloudFormation stack (`infra/template.yaml`) in your account:

| Resource | Purpose |
|---|---|
| S3 bucket | Reports (KMS, public access blocked, TLS only, 90-day expiry), kept on delete |
| ECR repository | The scanner image, built in your account |
| CodeBuild project | Builds the image from the code you cloned |
| ECS cluster + Fargate task definition | Runs the scan, 2 vCPU / 8 GB |
| Task role | `SecurityAudit` + `ViewOnlyAccess` + Prowler read-only additions, explicit deny on secret reads |
| Security group | Outbound HTTPS only, no inbound |
| SNS topic + email subscription | Report-ready message |
| EventBridge Scheduler schedule | Only if you chose daily, weekly or monthly |
| CloudWatch log group | Live progress: `aws logs tail /attackpath-agent/scanner --follow` |

## No prebuilt image: you can see everything that runs

There is no image from us. CodeBuild builds the image in your account from the folder you cloned:

- Base image: the official `python:3.12-slim` from ECR Public, pulled at build time.
- Prowler from PyPI, in its own virtual environment.
- The agent code in `agent/` and the prompts in `prompts/`.

The commit SHA of your clone is stamped into the image and printed in every report.

## How the scan works

```
Fargate task
 ├─ find Regions with resources
 ├─ Prowler, one service at a time, 4 in parallel, 10-minute timeout, one retry   ┐
 ├─ iam:SimulatePrincipalPolicy for every role and user (sensitive actions)        │ side by side
 ├─ active GuardDuty, Security Hub, Inspector, Access Analyzer findings per Region ┘
 ├─ group all five sources by resource (consolidated_by_resource.json)
 ├─ Strands agent (Bedrock Opus, extended thinking)
 │    follows prompts/assessment.md + prompts/runtime.md
 │    tools: findings from all sources, IAM simulation, read-only AWS calls, write report sections
 │    merges duplicates into one finding per root cause, lists every source
 ├─ build report.html, redact secrets, upload to S3
 ├─ email via SNS
 └─ exit → task stops
```

Each run writes to `s3://<bucket>/reports/<account>/<run-id>/`:

| File | Content |
|---|---|
| `report.html` | The report (CONFIDENTIAL, inline CSS, no scripts, printable) |
| `summary.json` | Counts, run status, prompt version |
| `iam_simulation.json` | Simulated sensitive permissions per principal |
| `security_services_findings.json` | Active GuardDuty, Security Hub, Inspector and Access Analyzer findings |
| `security_services_coverage.json` | Which service was on, off or failed in each Region |
| `consolidated_by_resource.json` | All five sources grouped by resource |
| `evidence/*.json` | Evidence the agent saved for findings |
| `prowler/<service>/*` | Raw Prowler CSV and OCSF JSON |
| `learnings.md` | The agent's suggestions for improving the prompt |

## Guardrails

- **Read-only, enforced twice.** The task role grants read access only and denies `GetSecretValue`, `GetParameter`, `kms:Decrypt`, `s3:GetObject` (outside the report bucket), DynamoDB reads and similar. The agent's `aws_read` tool also allows only Get/List/Describe/Simulate-style calls and blocks the secret-returning ones (`agent/guard.py`).
- **No shell, no internet tool.** Resource names, tags and policies can contain text an attacker wrote. The agent has no tool that runs commands or sends data out, so such text cannot make it change anything or leak anything.
- **Secrets are redacted** from every file before upload (access keys, `user:password@` URLs, `password=`, JWTs, private keys).
- **The report HTML is sanitized** and has a strict Content-Security-Policy. It cannot run scripts or load anything from outside.

## The prompt gets better over time

The agent follows `prompts/assessment.md` (the assessment method) and `prompts/runtime.md` (rules for running unattended).

- At setup you choose **bundled** (the prompt in your clone, frozen) or **github** (the latest from the branch you cloned, read at the start of each scan).
- With **github**, the agent resolves the branch to a commit SHA and reads the prompt at that commit. The report header links to that exact commit. If GitHub is unreachable, it uses the bundled copy and says so.
- A prompt change cannot give the agent new powers. The tools and the IAM role come from the image and the stack, not from the prompt.
- After each run, the agent writes general suggestions to `learnings.md` (no account details). Maintainers review them and update `prompts/` with a pull request. Deployments set to **github** pick up the change on their next scan.

Review the prompt: [prompts/assessment.md](prompts/assessment.md), [prompts/runtime.md](prompts/runtime.md), [history of changes](../../commits/main/prompts).

## Cost

You pay for what runs in your account: Bedrock tokens (most of the cost; Opus with thinking over a 1 to 3 hour run), Fargate for the task's runtime, CodeBuild for a few build minutes, and small S3, SNS, ECR and CloudWatch charges. Lower `ThinkingBudget` or `MaxRuntimeMinutes` to cap a run.

## Settings without questions

```bash
NONINTERACTIVE=1 EMAIL=secops@example.gov.in SCHEDULE=monthly SCHEDULE_HOUR=2 \
PROMPT_SOURCE=github ./deploy.sh
```

Other variables: `STACK_NAME`, `MODEL_ID`, `BEDROCK_REGION`, `SCAN_REGIONS`, `VPC_ID`, `SUBNET_IDS`, `ASSIGN_PUBLIC_IP`, `TIMEZONE`.

## Limits

- Single account. For an AWS Organization, deploy in each account, or extend the task role to assume a read-only role in member accounts.
- IAM simulation has no request context: tag, VPC and IP conditions are not evaluated. The report says so.
- Out of scope: application code, OS hardening inside instances, data contents, penetration testing.

## Develop

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r agent/requirements.txt pytest
pytest -q
docker build -t attackpath .
```

## License

MIT. See [LICENSE](LICENSE).
