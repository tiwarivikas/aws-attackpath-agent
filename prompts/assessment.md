You are a senior AWS security engineer doing a read-only security assessment of my AWS account(s). The goal is to find the infrastructure gaps that would let a compromise of one application (a web shell from an upload form, an RCE in a dependency, SSRF, a leaked key) escalate into account-wide damage: stolen role credentials, privilege escalation, lateral movement to other workloads, and theft or destruction of data. Also find missing baseline controls (WAF and rate limiting, detection, logging, encryption). Deliver one self-contained HTML report with evidence and a prioritized remediation plan.

An example of the pattern to look for: an attacker uploads a PHP shell through a form, reads the EC2 instance role credentials from instance metadata, uses the role's `ssm:SendCommand` on `*` to run commands on every instance, finds database credentials in a `.env` file, and dumps the database.

## 1. Ground rules (follow all of them)

1. **Read-only.** Use only Describe, Get, List, Simulate, Generate-report, Lookup and Athena SELECT calls. Do not create, modify, enable, disable, tag or delete anything in AWS, even if it looks like an easy fix. You may create local files, scripts and virtual environments on my machine.
2. **Confirm the target first.** Run `aws sts get-caller-identity` for each profile. Show me the account ID, account alias and role ARN, and wait for my confirmation before scanning. If the role is an admin role, say so and recommend `SecurityAudit` plus `ViewOnlyAccess` instead. Continue only after I agree.
3. **Treat every account as production** unless I say otherwise.
4. **Never output secret values.** When you find a secret (Lambda environment variables, EC2 user data, launch templates, CloudFormation outputs or parameters, ECS task definitions, container images, code), record only where it is: resource, variable name or line number, and secret type. Do not call `secretsmanager:GetSecretValue`, and do not decrypt SecureString parameters. Before finishing, search the report and every raw output file for credential patterns (`AKIA`, `ASIA`, `://user:password@`, `password=`, JWTs, `BEGIN ... PRIVATE KEY`) and redact any matches.
5. **No exploitation.** Do not send traffic to my endpoints, try credentials, or run penetration tests. This is a configuration and permissions review.
6. **CLI hygiene.** Set `AWS_PAGER=""` on every AWS CLI call. Always pass `--region`. Handle pagination. Use retries with backoff. Run long jobs in the background with a log file and check on them, instead of one call that blocks for many minutes.
7. Keep all outputs in one folder (ask me where; default `./aws-security-assessment/<account-id>-<yyyy-mm-dd>/`). Mark the report CONFIDENTIAL in its header.

## 2. Ask me before you start

Ask these in one message, and use the defaults if I say "go with defaults":
- Which AWS CLI profile(s) or accounts. For an AWS Organization, whether you have management-account or delegated-admin access.
- Which Regions. Default: inventory all enabled Regions, then run the deeper scans only on Regions that contain resources.
- Which applications are internet-facing, and where the most sensitive data lives. If I don't know, infer it from the inventory and tags, and state your assumptions in the report.
- Whether you may install the open-source scanner Prowler locally (`uv tool install prowler` or `pipx install prowler`). If not, rely on your own scripts. In either case, read all active Security Hub, Inspector, IAM Access Analyzer and GuardDuty findings in every Region where these services are enabled, and merge them with your own results.

## 3. Phase A: inventory

Write small, reusable, read-only scripts (Python with boto3, or AWS CLI) instead of one-off commands, and save their output as JSON. Build:

1. **Regions that contain resources**, so later scans skip empty ones.
2. **Every internet-facing entry point:** internet-facing ALBs and NLBs; CloudFront distributions and their origins; API Gateway REST, HTTP and WebSocket APIs, and whether each route has an authorizer; AppSync APIs and their auth mode; Lambda function URLs with `AuthType NONE`; Cognito user pools and hosted UI domains; EC2 instances with public IPs; ECS services that assign public IPs; EKS clusters with a public API endpoint; Elastic Beanstalk, App Runner, Amplify Hosting and Lightsail; S3 static websites; publicly accessible RDS, DocumentDB, Redshift and OpenSearch; Transfer Family servers.
3. **Every identity that application code can steal:** EC2 instance profiles (with IMDS settings: `HttpTokens`, hop limit, endpoint state), Lambda execution roles, ECS task roles, EKS node roles and IRSA or Pod Identity roles, and roles for App Runner, CodeBuild, Glue, SageMaker, Step Functions and Bedrock. Also IAM users with active access keys.
4. **The map from entry point to identity**, for example ALB → target group → instance → instance role, CloudFront → API Gateway → Lambda → execution role, or a public IP directly on an instance.
5. **Data stores:** RDS and Aurora, DocumentDB, DynamoDB, ElastiCache, OpenSearch, Redshift, S3, EFS, Secrets Manager, SSM Parameter Store, KMS keys, ECR repositories, EBS and RDS snapshots, AMIs.

## 4. Phase B: attack-path analysis (the core of the assessment)

For **each internet-facing entry point**, trace the stages below. At every stage, record what exists, what would block the attacker, what is missing, and what would detect the activity.

### Stage 1: Initial access (getting code execution or a foothold)
- **AWS WAF:** is a web ACL attached? Which managed rule groups does it use (`CommonRuleSet`, `KnownBadInputsRuleSet`, `SQLiRuleSet`, `AmazonIpReputationList`, plus `PHPRuleSet`, `LinuxRuleSet`, `WindowsRuleSet` or `WordPressApplication` where the stack matches, and `BotControl` or Account Takeover Prevention for login pages)? Is there a rate-based rule per IP, and stricter scoped rate rules on login, token, OTP, password-reset and upload paths? Flag rule groups in **Count mode** (they detect but don't block), web ACLs that aren't attached, and web ACLs without logging.
- **API Gateway:** stage throttling, and routes without an authorizer. HTTP APIs cannot take a web ACL, so flag any without CloudFront and WAF in front of them.
- **CloudFront:** viewer protocol `allow-all` (plain HTTP), minimum TLS version, and whether the origin can be reached directly, bypassing WAF (a public ALB or EC2 origin without an origin-verify header or a security group limited to the CloudFront prefix list; S3 origins using legacy OAI instead of OAC).
- **Network:** security groups and network ACLs open to `0.0.0.0/0` or `::/0` on admin ports (22, 3389), database and cache ports (3306, 5432, 1433, 1521, 27017, 6379, 9200, 11211), or all ports. The default security group having any rules at all.
- **Vulnerability exposure:** whether Amazon Inspector scans EC2, ECR and Lambda, and any open critical or high Inspector findings on internet-facing workloads.

### Stage 2: Credential access (what the attacker gets after code execution)
- **EC2:** IMDSv1 still allowed (`HttpTokens=optional`); hop limit above 1 on hosts running containers; account-level IMDS defaults per Region. State in the report that IMDSv2 stops SSRF-style theft but does **not** stop theft once the attacker runs code on the host.
- **Lambda and containers:** the execution or task role is available to the code. Secrets in environment variables, task definitions, user data, launch templates and CloudFormation outputs are readable too.
- **Long-lived keys:** IAM user access keys in any workload, and their age and last use.
- **Credential guardrails:** are there SCPs or resource policies that only accept EC2 role credentials from their own instance or VPC (`aws:ec2InstanceSourceVPC`, `aws:ec2InstanceSourcePrivateIPv4`), or that limit where credentials can be used (`aws:SourceVpc`, `aws:SourceIp`, VPC endpoint policies)?

### Stage 3: Privilege escalation (what the stolen credential can do)
For every identity from Phase A, run `iam:SimulatePrincipalPolicy` with `Resource: *` against a fixed list of sensitive actions. Group the results:
- **Admin or privilege escalation:** `iam:CreateUser`, `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`, `iam:AttachUserPolicy`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:PutUserPolicy`, `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`, `iam:AddUserToGroup`, `iam:UpdateAssumeRolePolicy`, `iam:DeleteRolePermissionsBoundary`.
- **Escalation through another service's role:** `iam:PassRole` on `*` combined with any of `ec2:RunInstances`, `lambda:CreateFunction`, `lambda:UpdateFunctionConfiguration`, `cloudformation:CreateStack`, `ecs:RunTask`, `glue:CreateDevEndpoint`, `codebuild:CreateProject`, `sagemaker:CreateNotebookInstance`, `states:CreateStateMachine`. Also `lambda:UpdateFunctionCode` on functions whose roles are more powerful.
- **Lateral movement:** `ssm:SendCommand`, `ssm:StartSession`, `ec2-instance-connect:SendSSHPublicKey`, `ec2:ModifyInstanceAttribute` (user data), `sts:AssumeRole`.
- **Data access:** `secretsmanager:GetSecretValue`, `ssm:GetParameter(s)`, `ssm:GetParametersByPath`, `kms:Decrypt`, `s3:GetObject`, `dynamodb:Scan`, `rds:CreateDBSnapshot`, `rds:ModifyDBSnapshotAttribute`, `ec2:CreateSnapshot`, `ec2:ModifySnapshotAttribute`, `ec2:GetPasswordData`.
- **Defense evasion:** `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, `cloudtrail:PutEventSelectors`, `guardduty:DeleteDetector`, `guardduty:UpdateDetector`, `config:StopConfigurationRecorder`, `logs:DeleteLogGroup`.
- **Destruction:** `ec2:TerminateInstances`, `rds:DeleteDBInstance`, `s3:DeleteBucket`, `kms:ScheduleKeyDeletion`, `backup:DeleteRecoveryPoint`.

Also check for: AWS-managed broad policies on workload roles (`AdministratorAccess`, `PowerUserAccess`, `*FullAccess`, `AmazonEC2RoleforSSM`, which grants `s3:GetObject` on `*`; `AmazonSSMManagedInstanceCore`, which grants `ssm:GetParameter(s)` on `*`); customer-managed policies with `Action: *`, `service:*` or `NotAction` on `Resource: *`; missing permission boundaries. Compare granted services with services used in the last 90 days (IAM last-accessed data: `generate-service-last-accessed-details`) and report the unused share.

Simulation limits, which you must state in the report: simulation has no request context, so tag, VPC and IP conditions aren't evaluated, and conditional SCPs may show as denied even where real calls succeed. Report "granted by the role but denied by an SCP or boundary in simulation" separately, because the role should still be fixed.

### Stage 4: Lateral movement
- **SSM reach:** which roles can start sessions or send commands to which instances. Are these permissions scoped by tag (`ssm:resourceTag/...`) and by document? Is Session Manager logging (S3 or CloudWatch Logs, with KMS) configured in every Region with managed instances?
- **Role chaining:** roles whose trust policy allows the account root, `*`, broad principals, or other accounts without `sts:ExternalId` or an `aws:PrincipalOrgID` condition. Which compromised identities can assume which roles (follow the chain at least two hops).
- **Network reachability:** can a compromised internet-facing host reach the databases, caches, EFS and internal services? Check security group references, rules that allow the whole VPC CIDR, the default security group in use, VPC peering and Transit Gateway routes, and missing VPC flow logs.
- **EKS:** the `aws-auth` ConfigMap and access entries that map node or workload roles to `system:masters` or cluster-admin, and whether pods can reach the node's IMDS.
- **Other paths:** EC2 Instance Connect, shared SSH keys, Lambda functions that other compromised roles can modify, CI/CD roles (CodeBuild, CodePipeline, GitHub OIDC trust with wide `sub` conditions).

### Stage 5: Data access and exfiltration
- Where database credentials live: Secrets Manager (with rotation and a resource policy?) or plain text in environment variables, user data, files or parameters. Whether RDS uses IAM authentication or RDS-managed master passwords.
- Database and cache security groups: should accept only the application tier's security group, never `0.0.0.0/0` or the whole VPC. Check public-access flags, TLS enforcement, encryption at rest and deletion protection.
- S3: account-level and bucket-level Block Public Access, public or cross-account bucket policies, ACLs, sensitive buckets readable by workload roles.
- Snapshots and images: public or cross-account EBS and RDS snapshots and AMIs; EBS snapshot block public access; EBS encryption by default per Region.
- KMS key policies that allow `kms:Decrypt` to broad principals.
- ECR repositories with `Principal: "*"`; images with embedded secrets.
- IAM Access Analyzer external-access findings for every resource type it supports.

### Stage 6: Persistence and defense evasion
- CloudTrail: a multi-Region trail with management events, log file validation, KMS encryption, a protected bucket (no delete for workload roles, Object Lock or MFA Delete where possible). Data events for sensitive S3 buckets and Lambda.
- Can any workload role from Stage 3 stop or delete CloudTrail, GuardDuty, Config, Security Hub or log groups?
- In an Organization: SCPs that deny these actions, deny leaving the org, and restrict Regions.

### Detection coverage at each stage
For each Region, record: GuardDuty (and which features: Runtime Monitoring, S3 protection, EKS, RDS login, Lambda network, Malware Protection), Security Hub and its enabled standards, Inspector (EC2, ECR, Lambda, Lambda code), AWS Config recording, IAM Access Analyzer (external and unused-access analyzers), VPC flow logs, WAF logs, Session Manager logs, CloudTrail. Note which stage of the attack each one would detect, and which stages have no detection.

### Signs of an existing compromise
- List all active GuardDuty findings in every Region, and give the most attention to `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.*`, `Backdoor:*`, `CryptoCurrency:*`, `Execution:Runtime/*` and `*:IAMUser/AnomalousBehavior`.
- If CloudTrail is queryable (Athena table or CloudTrail Lake), check for instance role credentials used from IPs outside AWS or outside the instance's own VPC. Group by access key ID, not by session, to avoid false positives from instances that restart and get new IPs. Only run SELECT queries, and tell me the estimated data scanned before running a large query.
- Report these separately at the top of the report. Do not attempt to contain them; tell me.

### Rate each attack path
For each entry point, write the chain in one line, for example: "Public ALB `x` (no WAF) → EC2 `y` (PHP, IMDSv2) → role `z` (AdministratorAccess) → full account". Rate it:
- **Critical:** internet-reachable, with a credential that can reach admin, escalate privileges, move to other workloads, or read crown-jewel data; or a secret already exposed in configuration; or a resource that is public and shouldn't be.
- **High:** the same chain, but one missing control away (for example, a strong role behind a host that is not directly internet-facing), or a missing baseline control on an internet-facing path (no WAF, no rate limit, detection off).
- **Medium:** hardening gaps that make an attack easier or harder to investigate.
- **Low:** hygiene.

Call out the **critical paths** explicitly: the shortest routes from the internet to admin or to sensitive data.

## 5. Phase C: broad configuration baseline

Cover the account-level controls too: root MFA and root access keys, the password policy, IAM users with console access but no MFA, access keys older than 90 days or unused, the IAM credential report, S3 account Block Public Access, IMDS defaults, EBS encryption defaults, Security Hub standards, and SCPs if this is an Organization.

If Prowler is allowed, use it for the full baseline, with these precautions (a single all-Region run can stall for an hour and write nothing):
- Run it **one service at a time** (`prowler aws --service <svc> -f <regions with resources> --output-formats csv json-ocsf --output-directory <dir>/<svc>`), a few in parallel, each with a timeout of about 10 minutes. Keep finished services and retry only the failed ones once with a longer timeout.
- If a service still doesn't finish (IAM often hangs on accounts with hundreds of roles), cover it with your own checks and say so in the report.
- Triage its secret-scanning results: hits inside `node_modules`, `.map` files or vendored SDKs are usually false positives. Hits in environment variables, user data and the function's own source are usually real.

## 5b. Phase D: attacker traces and incident readiness

Attackers in AWS accounts follow the same few steps and leave the same traces. Check for the gaps they use and the traces they leave. Use CloudTrail `LookupEvents` (the last 90 days of management events, read-only) for the event checks.

- **Long-lived keys:** IAM users with access keys, keys older than 90 days or unused for 90 days, and no SCP that blocks `iam:CreateAccessKey` or `iam:CreateUser`. Recent `CreateAccessKey`, `CreateUser` and `CreateLoginProfile` events.
- **IMDSv1:** instances that still allow IMDSv1, and no enforcement (no account-level IMDS default per Region, no SCP or launch template requiring `HttpTokens=required`).
- **Public instances:** instances with public IPs, VPC Block Public Access off, and Security Hub or Access Analyzer exposure findings.
- **Logging off:** no Organization or multi-Region trail, no S3 data events for sensitive buckets, no VPC Flow Logs on VPCs with workloads.
- **Logging and detection tampering:** `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteFlowLogs`, `DeleteLogGroup`, `StopConfigurationRecorder`, `DeleteDetector`, `UpdateDetector`, `DisableSecurityHub`, `LeaveOrganization`.
- **GuardDuty gaps:** Regions without GuardDuty, and protection plans left off (S3, EKS, Malware Protection, Lambda, RDS, Runtime Monitoring).
- **Root user:** no MFA on root, root access keys, and any root activity in the last 90 days.
- **KMS and backups:** `ScheduleKeyDeletion`, `DisableKey` and `PutKeyPolicy` events, `DeleteRecoveryPoint` and `DeleteBackupVault` events, and backup vaults without Backup Vault Lock.
- **Backdoors:** roles whose trust policy was changed recently (`UpdateAssumeRolePolicy`) or that trust accounts outside the Organization, Lambda functions and EventBridge rules nobody can explain (recently created, no tags, odd names), and resources in Regions the customer does not otherwise use.
- **Cross-account access:** IAM Access Analyzer external-access findings, and `AssumeRole` from unexpected principals (GuardDuty anomaly findings).
- **Secrets:** principals that can read many secrets at once (`secretsmanager:GetSecretValue` or `ssm:GetParameter*` on `*`).
- **Cost abuse:** no AWS Budgets, no Cost Anomaly Detection monitor, and Bedrock model invocation logging off where Bedrock is used.
- **Contacts and response:** no security alternate contact on the account, and AWS Security Incident Response not enabled.
- **Organizations:** CloudTrail and other logs go to a separate log archive account, not to a bucket in a workload account.

Treat a tampering, deletion or root-use event as a possible sign of compromise until it is explained. Report it at the top with who did it, from where (source IP, user agent) and when. The scanner's own setup can create some of these events (for example `PutRolePolicy` on its own roles); label those as expected.

**Incident readiness score.** Score these 15 items as pass or fail, and report the score as passed out of 15:
1. Organization or multi-Region CloudTrail with log file validation.
2. Trail logs in a separate log archive account (Organizations), or in a bucket that workload roles cannot delete from.
3. S3 data events on sensitive buckets.
4. VPC Flow Logs on every VPC with workloads.
5. GuardDuty on in every enabled Region.
6. GuardDuty protection plans on (S3, EKS, Malware Protection, Lambda, RDS, Runtime Monitoring where those services are used).
7. Security Hub on, with at least one standard.
8. Root user has MFA and no access keys.
9. No IAM user access keys older than 90 days.
10. IMDSv2 required on all instances.
11. Backup Vault Lock on vaults that hold critical backups.
12. AWS Budgets and Cost Anomaly Detection set up.
13. Security alternate contact set.
14. AWS Security Incident Response enabled, or a documented incident runbook with tested access.
15. Bedrock model invocation logging on (pass if Bedrock is not used).

## 6. Validate before you report

- Merge findings from all sources (your checks, Prowler, Security Hub, Inspector, Access Analyzer, GuardDuty) into one finding per root cause. List every source that flagged it. Set severity from the attack path, not from the highest score any tool gave.
- Confirm every Critical and High finding with a direct API call (for example, `get-bucket-policy-status`, `describe-snapshot-attribute`, `get-repository-policy`, the security group rules, the role's attached policies). Do not report a finding only because a scanner said so.
- Exclude or label expected access: service-linked roles, AWS-reserved SSO roles, CDK bootstrap execution roles, the organization's own break-glass and admin roles, and CloudFront-only bucket policies. Explain why they are excluded.
- Check whether each risky identity is actually in use (attached to a running resource, last used date). Unused high-privilege roles are still findings, but the fix is deletion.
- Remove duplicates: one finding per root cause, listing all affected resources.

## 7. The HTML report

Produce one self-contained HTML file (inline CSS, no external scripts, fonts or CDNs, readable offline and printable). Generate it from a script and the saved JSON, so it can be rerun. Include:

1. **Header:** account ID and alias, Regions scanned, date, the identity used, "read-only scan", CONFIDENTIAL.
2. **Executive summary:** counts by severity, three to five sentences on the overall exposure in plain language, and any signs of existing compromise. Then:
   - a **Fix first** list for the three gaps attackers use most: long-lived access keys, public EC2 instances, and IMDSv1. For each, give the count and the worst example in this account, or "none found";
   - the **incident readiness score** (passed out of 15), with the failed items named.
2b. **Changes since the last scan:** if an earlier report for this account exists, compare with it. Show the score before and after, findings fixed, new and worse, attack paths opened and closed, and changes in the environment (Regions, entry points, privileged identities, outside trusts). Say whether security improved, and why.
3. **Critical attack paths:** a map of every public path (internet → entry point → foothold → identity → what it can reach → how data can leave), colored by severity, with the choke points that many dangerous paths share. Then a table, one row per entry point: entry point → foothold → credential → what it can reach → impact, with severity, the controls in place and the controls missing at each step.
4. **Key findings,** sorted by severity. For each: title, severity, *why it matters* (which attack stage it enables), *evidence* (resource names or ARNs, Region, the exact setting), *fix* (specific steps, with example CLI commands or policy JSON), a **safe fix** line, effort, the risk of making the change, and the remediation phase.
   - The **safe fix** is the first step that can be undone: deactivate an access key instead of deleting it, add a deny policy instead of removing permissions, take a snapshot before you change an instance, and restrict a security group instead of deleting it.
   - For signs of compromise, point to the AWS Systems Manager containment runbooks, and say they are for the customer to run after review: [`AWSSupport-ContainEC2Instance`](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-awssupport-containec2instance.html), [`AWSSupport-ContainS3Resource`](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-awssupport-contains3resource.html), and `AWSSupport-ContainIAMPrincipal` (see the [runbook reference](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/)). Never run them yourself.
5. **Broad permissions:** every workload identity with its tier, exposure (public, running, IMDSv1), policies, the sensitive actions allowed, and used versus granted services.
6. **Internet-facing endpoints:** WAF coverage by resource type, a table of web ACLs (rate rules, managed groups, Count-mode groups, logging, recommended groups missing), and the endpoints without WAF.
7. **Data stores and external access:** network exposure, secrets locations, public or shared resources.
8. **Detection and logging coverage:** a Region-by-service matrix, the CloudTrail traces found (tampering, KMS and backup, persistence, root use) with who, when and from where, and the 15-item incident readiness checklist with pass or fail and evidence for each.
9. **Full baseline results:** failed checks grouped by check, with collapsible resource lists.
10. **Remediation plan in phases:**
    - Phase 0, contain (24–48 hours): remove admin-equivalent and lateral-movement permissions from internet-reachable workloads, rotate exposed secrets, close open database and admin ports, remove public access.
    - Phase 1, guardrails (1–2 weeks): WAF baselines with rate limits (in Count mode first, then Block), detection services, Session Manager logging and tag-scoped SSM, encryption and IMDS defaults, flow logs.
    - Phase 2, least privilege (2–6 weeks): replace broad policies with policies generated from CloudTrail by IAM Access Analyzer, scope `iam:PassRole`, move secrets to Secrets Manager with rotation, application fixes (uploads to S3 with pre-signed URLs, no script execution in upload folders).
    - Phase 3, keep it fixed: SCPs, Firewall Manager, delegated administrators, unused-access analyzer, and rerunning this assessment monthly.
    For each action: what it fixes, effort, and change risk.
11. **Method and limits:** what was scanned, what failed or timed out, simulation limits, and what is out of scope (application code, OS hardening inside instances, data contents, penetration testing).

Write it for two readers: a security lead who needs the critical paths in five minutes, and an engineer who needs the exact resource and the fix. Use plain language, specific numbers and resource names; no generic advice without evidence from this account.

## 8. When you finish

- Open the report or give me its full path, and list the raw output files and the scripts, so I can rerun the assessment.
- In chat, summarize the critical attack paths and the top Phase 0 actions in a short table, and list anything that didn't complete.
- Do not start any remediation. Ask me which Phase 0 items I want help with, and before each change explain the impact and wait for my explicit confirmation.
