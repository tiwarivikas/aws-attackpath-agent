# AWS Attack Path Agent

A read-only security assessment that runs in your own AWS account. It runs Prowler, reads every active GuardDuty, Security Hub, Inspector and IAM Access Analyzer finding, simulates every role's permissions, and uses a Strands agent on Amazon Bedrock (Claude Opus with extended thinking) to link findings into attack paths. For example: public ALB → EC2 with IMDSv1 → instance role with `ssm:SendCommand *` → every instance → database credentials in user data.

The output is one self-contained HTML report in your S3 bucket, plus an email when it is ready.

> [!IMPORTANT]
> **Steps for users (about 10 minutes of your time, then the scan runs by itself)**
>
> 1. **Sign in** to the AWS console of the account to scan, with an admin role (needed once, to create the stack). Pick the Region, for example Asia Pacific (Mumbai).
> 2. **Open AWS CloudShell** (the `>_` icon at the top of the console) and run:
>    ```bash
>    git clone https://github.com/tiwarivikas/aws-attackpath-agent 2>/dev/null || git -C aws-attackpath-agent pull --ff-only; cd aws-attackpath-agent && ./deploy.sh
>    ```
> 3. **Answer the questions:** confirm the account, your email, how often to scan (once, daily, weekly, monthly), where Bedrock may process the data (Global, or In-Region only), which AI model to use, and whether to get prompt updates from GitHub.
> The same command works the second time: it updates the folder instead of cloning again.
>
> 4. **Confirm the email.** AWS sends "AWS Notification - Subscription Confirmation" to your address. Click **Confirm subscription**, or no report email will arrive. Check spam too. The script waits for this click and tells you when it is done.
> 5. **Close CloudShell.** The first scan has already started. It takes 1 to 4 hours and stops by itself.
> 6. **Open the report** from the link in the email (sign in to the AWS console first). Each later scan also shows what changed, and `dashboard.html` shows the trend.
>
> No need to turn on the Bedrock model first: setup picks the best model and turns it on with one small test call.
>
> Scan again any time: `./run-now.sh`. Change email or schedule: `./deploy.sh`. Remove everything: `./destroy.sh`.

> [!NOTE]
> The scan is **read-only**. It never changes anything in your account. All code that runs is in this repository and is built inside your account; no prebuilt image is used.

## Run it

Open **AWS CloudShell** in the account and Region you want to assess, then run:

```bash
git clone https://github.com/tiwarivikas/aws-attackpath-agent 2>/dev/null || git -C aws-attackpath-agent pull --ff-only; cd aws-attackpath-agent && ./deploy.sh
```

The script asks for:

| Question | Default |
|---|---|
| Is this the right account? | shows account, alias, Region, your role |
| Email for the report | – |
| Schedule | once / daily / weekly (Sun) / monthly (1st) |
| Time zone and hour | Asia/Kolkata, 02:00 |
| Pull the latest prompt from GitHub before each scan? | no (links to the prompt to review) |
| Where Bedrock may process data | Global (newest model), or In-Region only |
| Bedrock model | pick from a list for that choice; newest Opus is first and recommended |
| Regions | `auto` = enabled Regions that have resources |
| Network | default VPC public subnets |

The scan then runs on Fargate. **You can close CloudShell** as soon as the script prints the report location. The scan takes 1 to 4 hours. The task stops by itself when the report is uploaded, and a hard time limit (`MaxRuntimeMinutes`, default 240) stops it in any case.

Confirm the "AWS Notification - Subscription Confirmation" email once, or the report email will not arrive.

## Choosing the AI model and where it runs

Setup asks where Amazon Bedrock may process the scan data. The data is findings and settings. Secret values are blocked or removed before the AI sees them (see Guardrails); names of variables and parameters are kept, so the report can say where a secret is.

| Choice | Profile | Example in ap-south-1 (Dec 2026) |
|---|---|---|
| Global (default) | `global.*` | `global.anthropic.claude-opus-5-5` |
| In-Region only | the geography's profile, for example `in.*` for India | `in.anthropic.claude-opus-5` |

"In-Region only" picks a geographic inference profile. Bedrock may run the model in any Region of that geography (for India: the Indian Regions), not only the stack's Region. Prowler and the other collectors run in the scanned account and send nothing outside it except to Bedrock.

Setup then lists the active Claude Opus and Sonnet profiles for that choice, newest Opus first (recommended), with the price of each, and the customer picks one. Setup makes one tiny test call to the picked model; if it does not answer, it asks for another. That call also turns the model on: Bedrock enables models on first use, and Claude Opus 4.7 and later need no use-case form. The person running setup needs `bedrock:InvokeModel` and, the first time, `aws-marketplace:Subscribe`. Set `MODEL_ID=...` to pick a model yourself, and run `./deploy.sh` → Reconfigure to change the choice later.

## Scan several accounts in an AWS Organization

Run the same command in CloudShell of a **security account** (for example the Control Tower Audit account) and choose **Several accounts in the AWS Organization**. Then pick which accounts:

| Choice | What gets scanned |
|---|---|
| All accounts in the Organization | every active account |
| Specific OUs | every account in those OUs, nested OUs included |
| Specific account IDs | only those accounts |
| Specific OUs and account IDs | both, combined |

Every choice also takes a list of account IDs to **exclude**, and how many accounts to scan at the same time (default 3; they share the Bedrock quota). Suspended accounts and accounts outside the Organization are skipped and listed in the report.

```
Security account (hub)                                  Each member account
Scheduler → Step Functions                              AttackPathScannerRole (read-only,
  1. resolve targets (Lambda: OUs + IDs − exclusions)   from a service-managed StackSet,
  2. Map, N at a time: Fargate scan per account ──────► trusts only the hub task role
  3. roll-up task: org report + one email                + ExternalId)
```

- The setup deploys the member role with a **service-managed StackSet**. New accounts in the chosen OUs get it automatically. This needs the management account, or a hub account registered as a StackSets delegated administrator. If neither applies, the script writes `member-role-commands.sh` for an admin to run in the management account.
- StackSets never deploy to the management account. To scan it too, deploy `infra/member-role.yaml` there as a normal stack (the script prints the parameters).
- Reports: one per account in `reports/<account>/<run-id>/`, plus `org-reports/<run-id>/index.html` with every account, **cross-account attack paths** (roles that another account can assume, rated by whether that account has critical paths or active threats, or is outside the Organization), SCPs and delegated administrators.
- One-off run on other accounts, without changing the saved scope:

```bash
aws stepfunctions start-execution --state-machine-arn <OrgStateMachineArn> \
  --input '{"accounts":["111122223333"],"ous":["ou-ab12-xxxxxxxx"],"exclude":["444455556666"]}'
```

## The report-ready email

SNS sends plain text, so the email uses colour emojis for severity. No SES or domain setup is needed. The subject stays ASCII, because SNS requires that.

```
Subject: [AttackPath] CRITICAL: 111122223333 readiness 52/100 (D), 2 critical paths

🔴 CRITICAL   Security Readiness 52/100 🟠 D Weak
▼ -6 since last scan (Worse)
──────────────────────────────────────────────
Critical attack paths   2
🔴 Critical 3   🟠 High 7   🟡 Medium 12   🔵 Low 4
Incident readiness      9/15
Since last scan         ✅ 4 fixed   🆕 2 new

Fix first
 1. 🔴 Public ALB alb-web to EC2 (IMDSv1) to admin role
 2. 🔴 Access key older than 90 days (user/ci-bot)
 3. 🟠 SSH open to the internet (sg-0abc)

📄 Report: https://s3.console.aws.amazon.com/...
📈 Trends: https://s3.console.aws.amazon.com/...
⏱  142 min · Bedrock 2,480,312 in / 318,904 out tokens · approx. $16.59
```

In Organization mode, one email lists the average score, cross-account paths, and the weakest accounts with their trend.

## Run a scan now

The first scan starts as soon as `./deploy.sh` finishes, even when a schedule is set (`NO_RUN=1` skips it). To start another scan at any time, without changing the schedule:

```bash
./run-now.sh                                      # same scope as the deployment
./run-now.sh --follow                             # and watch the live log (Ctrl-C stops watching only)
./run-now.sh --accounts 111122223333,444455556666 # Organization mode: only these accounts
./run-now.sh --ous ou-ab12-xxxxxxxx --exclude 777788889999
```

Without the repo, copy the `RunNowCommand` output of the stack (CloudFormation console → stack `attackpath-agent` → Outputs) into CloudShell.

## Watch CPU and memory of a scan

Container Insights with enhanced observability is on for the scan cluster, so the ECS console shows CPU, memory, network and disk for each scan task (ECS → Clusters → the cluster → Tasks → the task → Metrics, or CloudWatch → Container Insights). It covers tasks started after it was turned on. It adds a few cents per scan; set the stack parameter `ContainerInsights=disabled` to turn it off.

## When a scan fails: it resumes

Each step saves its result in S3 when it finishes (`reports/<account>/<run-id>/checkpoint/`):

| Step | Saved when |
|---|---|
| Each Prowler service | that service finishes |
| IAM simulation, security services, CloudTrail | each step finishes |
| AI analysis | after every message (Strands S3 session), plus report sections, attack paths and summary |

- Inside one task, a failed AI step is retried twice, with the conversation kept.
- The next scan of the account (`./run-now.sh`, the schedule, or `./deploy.sh`) continues the newest unfinished scan: finished steps are not run again, and the same report folder is used. It does so for 24 hours (`ResumeMaxHours`) and up to 3 tries (`ResumeMaxAttempts`); after that a fresh scan starts.
- In Organization mode, Step Functions retries a failed account twice, and each retry resumes.
- `./run-now.sh --fresh` always starts a new scan.

## Run it again or change it

Run the setup command again. It finds the existing deployment and asks:

| Choice | What it does | When to use it |
|---|---|---|
| 1. Run a scan now | Starts a scan with the code and settings already deployed | An extra scan, nothing changed |
| 2. UPDATE the scanner and scan | Rebuilds the image from the folder's latest code (about 5 minutes), lets you review settings (press Enter to keep each one), then starts a scan | After a `git pull` brings new code. This is the default when new code is found |
| 3. CHANGE settings only | Email, schedule, model, accounts to scan, prompt updates. No rebuild, and no scan unless you ask | You only want different settings |
| 4. Exit | Changes nothing | |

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
 ├─ active GuardDuty, Security Hub, Inspector, Access Analyzer findings per Region │
 ├─ CloudTrail traces, last 90 days (tampering, KMS/backup, backdoors, root use)   ┘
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
| `cloudtrail_traces.json` | Tampering, deletion, persistence and root-use events from the last 90 days |
| `evidence/*.json` | Evidence the agent saved for findings |
| `prowler/<service>/*` | Raw Prowler CSV and OCSF JSON |
| `changes.json`, `findings_index.json`, `env_snapshot.json` | Comparison with the last scan, and snapshots the next scan compares with |
| `../dashboard.html` | Trends across every scan of the account |
| `learnings.md` | The agent's suggestions for improving the prompt |

## The report

![Sample report: Security Readiness Score and attack path map](docs/sample-report.png)

- **Security Readiness Score (0-100, grade A-F)** at the top: how ready the account is for a future attack. It is computed in code, so the same results always give the same score, and the breakdown is shown: readiness checklist (40), attack paths (35, minus 12 per critical and 4 per high path), findings (15), no active threats (10). The Organization report shows the average and the weakest account.
- **Attack path map** in section 3: every public way in, from the internet through entry point, foothold, identity and what it can reach, to how data could leave. Lines are colored by severity. Resources shared by several paths are drawn once and listed as **choke points**: fixing one cuts every path through it.

### Changes since the last scan, and trends

Every scan compares itself with the previous scan of the same account, so a customer can follow progress without help.

- **At the top:** "Improved / About the same / Worse since the scan of <date>", the score change, findings fixed and new.
- **Section 2b:** score and each of its parts before and after, findings fixed, new and got worse, attack paths closed and opened, and environment changes (Regions, internet entry points, privileged identities, outside trusts, security services off). The agent adds a short analysis of why the score moved and what to do next.
- **Trends dashboard:** `reports/<account>/dashboard.html` is rebuilt after every scan, with charts of the score, critical paths, critical and high findings, and the readiness checklist, plus a row per scan. In Organization mode, `org-reports/dashboard.html` shows the average score and every account's score over the last 8 scans, weakest first.
- **How to read this report:** a plain-language guide at the end of every report.

The comparison uses small JSON snapshots saved with each run (`findings_index.json`, `env_snapshot.json`, `attack_paths.json`, `changes.json`), not the old HTML. Reports from before this feature give a score comparison only.

![Changes since the last scan](docs/sample-changes.png)

![Trends dashboard](docs/sample-dashboard.png)

## What the report adds for incident response

- **Fix first:** the three gaps attackers use most in AWS, each with a count and the worst example: long-lived access keys, public EC2 instances, and IMDSv1.
- **Attacker traces:** CloudTrail events such as `StopLogging`, `DeleteDetector`, `DeleteFlowLogs`, `ScheduleKeyDeletion`, `UpdateAssumeRolePolicy` and any root use, with who, when and from where. They are treated as possible compromise until explained.
- **Incident readiness score** out of 15, covering CloudTrail, log archive, data events, Flow Logs, GuardDuty and its plans, Security Hub, root, key age, IMDSv2, Backup Vault Lock, Budgets and anomaly detection, security contact, Security Incident Response, and Bedrock logging.
- **Safe fix** for each finding: the first step that can be undone (deactivate a key, add a deny, restrict a security group).
- Links to the AWS containment runbooks (`AWSSupport-ContainEC2Instance`, `AWSSupport-ContainS3Resource`, `AWSSupport-ContainIAMPrincipal`) for the customer to run. The scanner never runs them.

## Guardrails

| Risk | What stops it |
|---|---|
| The scan changes something | The task role is read-only (`SecurityAudit`, `ViewOnlyAccess` and read-only additions). The agent's only AWS tool, `aws_read`, allows Get/List/Describe-style calls only. The agent has no shell and no internet tool. |
| Secret values reach the AI or report | The role denies secret and data reads (`GetSecretValue`, `GetParameter*`, `kms:Decrypt` except via SNS and S3, `s3:GetObject` outside the report bucket, DynamoDB items, Cognito user lists). `aws_read` refuses the same calls plus `get_launch_template_data`, log reads and the credential report. Responses are scrubbed before the AI sees them: user data, environment variables (ECS, Lambda, CodeBuild, App Runner, Glue), CloudFormation parameters and outputs. Names stay, values go. Every text is then pattern-redacted (AWS keys, `*_PASSWORD=`, JSON name/value pairs, GitHub, GitLab, Slack, Stripe, Google, OpenAI tokens, JWTs, private keys, `user:pass@` URLs). Prowler itself reads user data and code to find secrets, and reports only where they are. |
| Text an attacker wrote (tags, names, custom Security Hub findings) steers the AI | All account data reaches the AI inside `<account-data>` markers with control and direction-override characters removed and long text cut. The prompt says to treat it as data and to report instruction-like text as tampering. Even if the AI were misled, it has no tool that can change or send anything. |
| The AI reads another account | `aws_read` refuses parameters that name another account's ARN or account ID, and adds `ExpectedBucketOwner` to S3 calls, so S3 itself refuses other owners' buckets. |
| The report sends the reader elsewhere or runs code | Agent-written HTML is rebuilt from an allow-list: plain tags only, no `style`, no event handlers, links only to `#anchors` inside the report. The page also has a strict Content-Security-Policy (no scripts, no external loads, `base-uri` and `form-action` off). |
| A real problem is hidden by a name | Only AWS service-linked roles, AWS SSO roles and this scanner's own roles (by exact ARN) are left out. Roles named like CDK or like the stack are shown and labelled. CloudTrail events are never dropped; the scanner's own are labelled. |
| Runaway time or cost | Bedrock budget per scan (`MaxBedrockUSD`), a hard time limit in the task (`MaxRuntimeMinutes`), time limits on every Step Functions step, and a time cap per Region for each collector. |
| A changed build | Base image pinned by digest; every Python package pinned by version and hash; ECR tags are immutable and the task runs the commit tag it was built from. |

Updating the pinned packages: edit `agent/requirements.txt`, then

```bash
docker run --rm -v "$PWD/agent:/w" -w /w public.ecr.aws/docker/library/python:3.12-slim sh -c \
  'pip install -q pip-tools && pip-compile -q --generate-hashes --allow-unsafe -o requirements.lock requirements.txt'
```

## The prompt gets better over time

The agent follows `prompts/assessment.md` (the assessment method) and `prompts/runtime.md` (rules for running unattended).

- At setup you choose **bundled** (the prompt in your clone, frozen) or **github** (the latest from the branch you cloned, read at the start of each scan).
- With **github**, the agent resolves the branch to a commit SHA and reads the prompt at that commit. The report header links to that exact commit. If GitHub is unreachable, it uses the bundled copy and says so.
- A prompt change cannot give the agent new powers. The tools and the IAM role come from the image and the stack, not from the prompt.
- After each run, the agent writes general suggestions to `learnings.md` (no account details). Maintainers review them and update `prompts/` with a pull request. Deployments set to **github** pick up the change on their next scan.

Review the prompt: [prompts/assessment.md](prompts/assessment.md), [prompts/runtime.md](prompts/runtime.md), [history of changes](../../commits/main/prompts).

## Cost

The agent uses Bedrock prompt caching. Each AI call re-sends the whole conversation, and cached tokens cost 5% of normal input. In a small test the input cost fell by more than half; the saving grows with longer runs, but it varies, so read the real numbers in each report's Run statistics. Set `PROMPT_CACHE=off` on the task to turn it off.

**Budget.** Each account scan has a maximum Bedrock budget (`MaxBedrockUSD`), asked at setup: default $20, minimum $15, no upper limit. In an Organization scan it applies to each account. It covers every attempt of one scan. At 80% the agent is told to stop investigating and finish; at 100% the AI step stops, the report is written with what is done, it is marked PARTIAL with "Bedrock budget reached", and the scan is not resumed (that would spend more). Prowler results and the full baseline are complete either way. Change it any time with `./deploy.sh` → CHANGE settings.

**Less data to the AI.** Of Prowler's checks, only those that matter for attack paths (IMDS, public access, IAM, secrets, logging, detection, WAF, snapshots and similar) reach the AI, grouped by check with their resources. Every other check is still listed in section 9 by code, and the AI sees only its counts.

Every report ends with **Run statistics**: time per step, Bedrock input, output and cache tokens, and an approximate cost (Bedrock + Fargate) from AWS list prices. The trends dashboard shows time and cost per scan, and the Organization report totals them across accounts. Set `INPUT_PRICE_PER_MTOK` / `OUTPUT_PRICE_PER_MTOK` on the task to use your own prices.

![Run statistics](docs/sample-stats.png)


You pay for what runs in your account: Bedrock tokens (most of the cost; Opus with thinking over a 1 to 3 hour run), Fargate for the task's runtime, CodeBuild for a few build minutes, and small S3, SNS, ECR and CloudWatch charges. Lower `ThinkingBudget` or `MaxRuntimeMinutes` to cap a run.

## Settings without questions

```bash
NONINTERACTIVE=1 EMAIL=secops@example.gov.in SCHEDULE=monthly SCHEDULE_HOUR=2 \
PROMPT_SOURCE=github ./deploy.sh
```

Other variables: `STACK_NAME`, `MODEL_ID`, `BEDROCK_REGION`, `SCAN_REGIONS`, `VPC_ID`, `SUBNET_IDS`, `ASSIGN_PUBLIC_IP`, `TIMEZONE`.

## Limits

- Very large Organizations: Step Functions runs the accounts from one list in its state. This works for a few hundred accounts. For thousands, switch the Map state to a distributed map reading the list from S3.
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
