#!/usr/bin/env bash
# AWS Attack Path Agent: one-command setup from AWS CloudShell.
#
#   git clone https://github.com/tiwarivikas/aws-attackpath-agent 2>/dev/null || git -C aws-attackpath-agent pull --ff-only; cd aws-attackpath-agent && ./deploy.sh
#
# What it does, in this account only:
#   1. Asks a few questions (email, schedule, prompt updates).
#   2. Deploys one CloudFormation stack (S3, ECR, CodeBuild, ECS, SNS, Scheduler).
#   3. Builds the scanner image with CodeBuild from THIS folder (no prebuilt image).
#   4. Starts a Fargate task. The task stops by itself when the report is in S3.
# CloudShell can be closed as soon as the script prints the report location.
#
# Every answer can be preset with an env var (EMAIL, SCHEDULE, SCHEDULE_HOUR, TIMEZONE,
# PROMPT_SOURCE, INFERENCE_SCOPE=global|regional, MODEL_ID, SCAN_REGIONS, SUBNET_IDS, VPC_ID, ASSIGN_PUBLIC_IP, and for an
# Organization: SCOPE=org, TARGET_OUS, TARGET_ACCOUNTS, EXCLUDE_ACCOUNTS, MAX_CONCURRENCY).
# NONINTERACTIVE=1 takes the presets or defaults without asking.
set -euo pipefail
cd "$(dirname "$0")"

STACK="${STACK_NAME:-attackpath-agent}"
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
[ -n "$REGION" ] || { echo "Set AWS_REGION first, for example: export AWS_REGION=ap-south-1" >&2; exit 1; }
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION" AWS_PAGER=""
USER_MODEL_ID="${MODEL_ID:-}"  # an explicit MODEL_ID skips automatic model choice

# ---------- colours (off with NO_COLOR=1 or when output is not a terminal) ----------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  B=$'\e[1m'; N=$'\e[0m'; DIM=$'\e[38;5;245m'
  G=$'\e[1;38;5;120m'     # default / ok
  Y=$'\e[1;38;5;221m'     # question
  C=$'\e[1;38;5;81m'      # step header
  O=$'\e[38;5;81m'        # option number
  RD=$'\e[1;38;5;203m'    # error
  W=$'\e[1;38;5;214m'     # warning / action needed
  L=$'\e[4;38;5;111m'     # link
else
  B=""; N=""; DIM=""; G=""; Y=""; C=""; O=""; RD=""; W=""; L=""
fi
STEP=0
info() { # section header with a step number
  STEP=$((STEP + 1))
  local t="━━ Step $STEP · $* "
  printf '\n%s%s%s%s\n' "$C" "$t" "$(printf '━%.0s' $(seq 1 $((60 - ${#t} > 4 ? 60 - ${#t} : 4))))" "$N"
}
ok()   { printf ' %s✔%s %s\n' "$G" "$N" "$*"; }
warn() { printf ' %s⚠%s %s\n' "$W" "$N" "$*"; }
die()  { printf '%s✖ ERROR:%s %s\n' "$RD" "$N" "$*" >&2; exit 1; }
note() { printf '%s  %s%s\n' "$DIM" "$*" "$N"; }
link() { printf '    %s%s%s\n' "$L" "$*" "$N"; }
TTY=/dev/tty; [ -r "$TTY" ] || TTY=/dev/stdin

# ask VAR "question" default  -> preset env value wins over default
ask() {
  local __v=$1 q=$2 def ans
  def=${!1:-${3:-}}
  if [ "${NONINTERACTIVE:-0}" = 1 ]; then printf -v "$__v" '%s' "$def"; return; fi
  read -r -p "${Y}? $q${N}${def:+ [${G}$def${N}]}: ${B}" ans <"$TTY" || true
  printf '%s' "$N"
  printf -v "$__v" '%s' "${ans:-$def}"
}
# choose VAR "question" default-index opt1 opt2 ...   (sets VAR to the option text)
choose() {
  local __v=$1 q=$2 def=$3; shift 3
  local opts=("$@") i ans
  if [ -n "${!__v:-}" ]; then
    for i in "${!opts[@]}"; do
      if [ "${opts[$i]}" = "${!__v}" ] || [ "${opts[$i]%% *}" = "${!__v}" ]; then def=$((i + 1)); fi
    done
  fi
  if [ "${NONINTERACTIVE:-0}" = 1 ]; then printf -v "$__v" '%s' "${opts[$((def-1))]}"; return; fi
  printf '%s? %s%s\n' "$Y" "$q" "$N"
  for i in "${!opts[@]}"; do
    if [ $((i + 1)) = "$def" ]; then
      printf '    %s%d)%s %s%s%s  %s(default)%s\n' "$O" $((i+1)) "$N" "$G" "${opts[$i]}" "$N" "$G" "$N"
    else
      printf '    %s%d)%s %s\n' "$O" $((i+1)) "$N" "${opts[$i]}"
    fi
  done
  read -r -p "  Choose [${G}${def}${N}]: ${B}" ans <"$TTY" || true
  printf '%s' "$N"
  ans=${ans:-$def}
  [[ "$ans" =~ ^[0-9]+$ ]] && [ "$ans" -ge 1 ] && [ "$ans" -le "${#opts[@]}" ] || die "invalid choice: $ans"
  printf -v "$__v" '%s' "${opts[$((ans-1))]}"
}
yesno() { local a; ask a "$1 ${N}(y/n)${Y}" "$2"; [[ "$a" =~ ^[Yy] ]]; }

stack_out()   { aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
stack_param() { aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Parameters[?ParameterKey=='$1'].ParameterValue" --output text 2>/dev/null | sed 's/^None$//'; }

# ---------- 0. preflight ----------
info "Checking access"
IDENT=$(aws sts get-caller-identity --output json) || die "no AWS credentials in this shell"
ACCOUNT=$(echo "$IDENT" | python3 -c 'import json,sys;print(json.load(sys.stdin)["Account"])')
CALLER=$(echo "$IDENT" | python3 -c 'import json,sys;print(json.load(sys.stdin)["Arn"])')
ALIAS=$(aws iam list-account-aliases --query 'AccountAliases[0]' --output text 2>/dev/null | sed 's/^None$//' || true)
echo
echo "  Account : ${B}$ACCOUNT${N} ${ALIAS:+($ALIAS)}"
echo "  Region  : $REGION"
echo "  You are : $CALLER"
echo "  Stack   : $STACK"
echo
note "The scanner is read-only. It reads configuration and permissions in this"
note "account and never changes them. Setup itself creates the stack above."
yesno "Is this the right account to assess?" "y" || die "stopped. Switch account or Region and run again."

# GitHub repo of this clone, for the prompt auto-update option.
ORIGIN=$(git remote get-url origin 2>/dev/null || true)
GH_REPO=none; GH_REF=main
if [[ "$ORIGIN" =~ github\.com[:/]([^/]+)/([^/]+)$ ]]; then
  GH_REPO="${BASH_REMATCH[1]}/${BASH_REMATCH[2]%.git}"
  GH_REF=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)
  [ "$GH_REF" = HEAD ] && GH_REF=main
fi
if git fetch -q origin 2>/dev/null; then
  BEHIND=$(git rev-list --count 'HEAD..@{u}' 2>/dev/null || echo 0)
  if [ "${BEHIND:-0}" -gt 0 ]; then
    warn "this folder is $BEHIND change(s) behind GitHub. Get them with: git pull --ff-only, then run ./deploy.sh again"
  fi
fi
SRC_SHA=$(git rev-parse --short=12 HEAD 2>/dev/null || echo local)
if [ -n "$(git status --porcelain 2>/dev/null || true)" ]; then
  SRC_SHA="${SRC_SHA}-modified-$(date -u +%Y%m%d%H%M%S)"  # ECR tags are immutable: never reuse one
fi

# ---------- 1. existing deployment? ----------
STATUS=$(aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || echo NONE)
MODE=new
case "$STATUS" in
  NONE) ;;
  *_IN_PROGRESS) die "stack $STACK is busy ($STATUS). Try again in a few minutes." ;;
  ROLLBACK_COMPLETE|ROLLBACK_FAILED|DELETE_FAILED) die "stack $STACK is in $STATUS. Run ./destroy.sh, then ./deploy.sh." ;;
  *)
    info "Found an existing deployment ($STATUS)"
    echo "  Email    : $(stack_param NotificationEmail)"
    echo "  Schedule : $(stack_out ScheduleSummary)"
    echo "  Model    : $(stack_param ModelId) ($(stack_param InferenceScope) inference)"
    echo "  Prompt   : $(stack_param PromptSource) $( [ "$(stack_param PromptSource)" = github ] && stack_param PromptRepo )"
    echo "  Reports  : s3://$(stack_out ReportBucket)/reports/"
    if [ "$(stack_param OrgMode)" = true ]; then
      echo "  Scope    : Organization - OUs [$(stack_param TargetOUs)] accounts [$(stack_param TargetAccounts)] exclude [$(stack_param ExcludeAccounts)] (empty = all)"
    else
      echo "  Scope    : this account only"
    fi
    # Which code is deployed? CodeBuild tags the image with the commit it was built from.
    DEPLOYED_SHA=$(stack_param ImageTag)
    if [ "$DEPLOYED_SHA" = latest ] || [ -z "$DEPLOYED_SHA" ]; then  # deployed before pinned tags
      DEPLOYED_SHA=$(aws ecr describe-images --repository-name "$(stack_out RepositoryUri | cut -d/ -f2-)" \
        --image-ids imageTag=latest --query 'imageDetails[0].imageTags' --output text 2>/dev/null \
        | tr '\t' '\n' | grep -v '^latest$' | head -1 || true)
    fi
    NEW_CODE=0; ACT_DEF=1
    if [ -n "$DEPLOYED_SHA" ] && [ "${DEPLOYED_SHA%%-modified*}" != "${SRC_SHA%%-modified*}" ]; then NEW_CODE=1; ACT_DEF=2; fi
    if [ "$NEW_CODE" = 1 ]; then
      warn "the code in this folder (${B}$SRC_SHA${N}) differs from the deployed scanner (${B}$DEPLOYED_SHA${N}). Choose 2 to update."
    else
      echo "  Code     : $SRC_SHA (up to date)"
    fi
    echo
    choose ACTION "What do you want to do?" "$ACT_DEF" \
      "Run a scan now                  ${DIM}keep code and settings as they are${N}" \
      "UPDATE the scanner and scan     ${DIM}rebuild from this folder's code (~5 min), review settings, then scan${N}" \
      "CHANGE settings only            ${DIM}email, schedule, model, accounts, prompt updates; no rebuild, no scan${N}" \
      "Exit"
    case "$ACTION" in
      Run*)    MODE=run ;;
      UPDATE*) MODE=update ;;
      CHANGE*) MODE=reconfigure ;;
      *)       exit 0 ;;
    esac
    # Prefill answers from the deployed stack.
    EMAIL=${EMAIL:-$(stack_param NotificationEmail)}
    SCHEDULE=${SCHEDULE:-$(stack_param Schedule)}; [ "$SCHEDULE" = none ] && SCHEDULE=once
    SCHEDULE_HOUR=${SCHEDULE_HOUR:-$(stack_param ScheduleHour)}
    TIMEZONE=${TIMEZONE:-$(stack_param ScheduleTimezone)}
    PREV_PROMPT_SOURCE=$(stack_param PromptSource)
    INFERENCE_SCOPE=${INFERENCE_SCOPE:-$(stack_param InferenceScope)}
    MAX_BEDROCK_USD=${MAX_BEDROCK_USD:-$(stack_param MaxBedrockUSD)}
    PREV_MODEL_ID=$(stack_param ModelId)
    BEDROCK_REGION=${BEDROCK_REGION:-$(stack_param BedrockRegion)}
    SCAN_REGIONS=${SCAN_REGIONS:-$(stack_param ScanRegions)}
    VPC_ID=${VPC_ID:-$(stack_param VpcId)}
    SUBNET_IDS=${SUBNET_IDS:-$(stack_param SubnetIds)}
    ASSIGN_PUBLIC_IP=${ASSIGN_PUBLIC_IP:-$(stack_param AssignPublicIp)}
    if [ "$(stack_param OrgMode)" = true ]; then
      SCOPE=${SCOPE:-org}
      TARGET_OUS=${TARGET_OUS:-$(stack_param TargetOUs)}
      TARGET_ACCOUNTS=${TARGET_ACCOUNTS:-$(stack_param TargetAccounts)}
      EXCLUDE_ACCOUNTS=${EXCLUDE_ACCOUNTS:-$(stack_param ExcludeAccounts)}
      MAX_CONCURRENCY=${MAX_CONCURRENCY:-$(stack_param MaxConcurrency)}
      NOTIFY_EACH=${NOTIFY_EACH:-$(stack_param NotifyEachAccount)}
      EXTERNAL_ID=${EXTERNAL_ID:-$(stack_param ExternalId)}
    fi
    ;;
esac

# ---------- network check ----------
# The scan task needs outbound HTTPS to AWS APIs, ECR and (optionally) GitHub. Check the route
# and VPC Block Public Access before deploying, so a scan never "starts" and then cannot run.
net_check() {
  local vpc=$1 subnets=$2 pubip=$3 bpa excl problems
  bpa=$(aws ec2 describe-vpc-block-public-access-options \
    --query 'VpcBlockPublicAccessOptions.InternetGatewayBlockMode' --output text 2>/dev/null || echo off)
  excl=$(aws ec2 describe-vpc-block-public-access-exclusions --output json 2>/dev/null || echo '{}')
  problems=$(aws ec2 describe-route-tables --filters "Name=vpc-id,Values=$vpc" --output json | python3 -c '
import json, sys
rts = json.load(sys.stdin)["RouteTables"]
subnets, pubip, bpa = sys.argv[1].split(","), sys.argv[2], sys.argv[3]
excl = json.loads(sys.argv[4] or "{}").get("VpcBlockPublicAccessExclusions", [])
vpc = rts[0]["VpcId"] if rts else ""
main = next((r for r in rts if any(a.get("Main") for a in r.get("Associations", []))), None)
def excluded(sub):
    for e in excl:
        if e.get("State", "").endswith("complete") and e.get("InternetGatewayExclusionMode") in ("allow-egress", "allow-bidirectional") \
           and (e.get("ResourceArn", "").endswith("/" + sub) or e.get("ResourceArn", "").endswith("/" + vpc)):
            return True
    return False
for sub in subnets:
    rt = next((r for r in rts if any(a.get("SubnetId") == sub for a in r.get("Associations", []))), main)
    tgt = ""
    for rr in (rt or {}).get("Routes", []):
        if rr.get("DestinationCidrBlock") == "0.0.0.0/0" and rr.get("State") == "active":
            tgt = rr.get("GatewayId") or rr.get("NatGatewayId") or rr.get("TransitGatewayId") or rr.get("NetworkInterfaceId") or "other"
    if not tgt:
        print(f"{sub}: no active route to the internet (0.0.0.0/0)")
    elif tgt.startswith("igw-"):
        if pubip != "ENABLED":
            print(f"{sub}: routes through an internet gateway, so the task needs a public IP (AssignPublicIp=ENABLED)")
        if bpa == "block-bidirectional" and not excluded(sub):
            print(f"{sub}: VPC Block Public Access ({bpa}) blocks internet-gateway traffic for this subnet")
' "$subnets" "$pubip" "$bpa" "$excl")
  if [ -n "$problems" ]; then
    printf '%s\n' "$problems" | while IFS= read -r l; do warn "$l"; done
    die "the scan task could not reach AWS from these subnets. Use private subnets with a NAT gateway (SUBNET_IDS=..., ASSIGN_PUBLIC_IP=DISABLED), or add a VPC Block Public Access exclusion (allow-egress) for $vpc."
  fi
  ok "network: subnets reach the internet${bpa:+ (VPC Block Public Access: $bpa)}"
}

# ---------- 2. questions ----------
ORG_MODE=false
valid_ids() { # valid_ids "a,b" regex -> fails on the first bad item
  local x; for x in ${1//,/ }; do [[ "$x" =~ $2 ]] || { warn "not a valid ID: $x"; return 1; }; done
}
csv() { echo "$1" | tr ' ;' ',,' | tr -s ',' | sed 's/^,//;s/,$//;s/^-$//'; }

org_questions() {
  local org mgmt root def kdef ndef
  org=$(aws organizations describe-organization --output json 2>/dev/null) || {
    warn "this account cannot read AWS Organizations, so only this account can be scanned"; SCOPE=account; return 0; }
  mgmt=$(echo "$org" | python3 -c 'import json,sys;print(json.load(sys.stdin)["Organization"]["MasterAccountId"])')
  MGMT_ACCOUNT=$mgmt
  def=1; [ "${SCOPE:-}" = org ] && def=2
  choose SCOPE_CHOICE "What should be scanned?" "$def" "This account only" "Several accounts in the AWS Organization"
  if [ "$SCOPE_CHOICE" = "This account only" ]; then SCOPE=account; return 0; fi
  SCOPE=org; ORG_MODE=true
  if [ "$ACCOUNT" = "$mgmt" ]; then
    warn "this is the management account. A security account (for example the Control Tower Audit account,"
    warn "registered as a delegated administrator) is the better place for the scanner."
  fi
  root=$(aws organizations list-roots --query 'Roots[0].Id' --output text 2>/dev/null || true)
  ORG_ROOT=$root
  if [ -n "$root" ]; then
    note "Top-level OUs (nested OUs are included when you pick an OU):"
    aws organizations list-organizational-units-for-parent --parent-id "$root" \
      --query 'OrganizationalUnits[].[Id,Name]' --output text 2>/dev/null | sed 's/^/    /' || true
    echo "    $root  (root = every account)"
  fi
  kdef=1
  if [ -n "${TARGET_OUS:-}" ] && [ -n "${TARGET_ACCOUNTS:-}" ]; then kdef=4
  elif [ -n "${TARGET_OUS:-}" ]; then kdef=2
  elif [ -n "${TARGET_ACCOUNTS:-}" ]; then kdef=3; fi
  choose TARGET_KIND "Which accounts?" "$kdef" \
    "All accounts in the Organization" "Specific OUs" "Specific account IDs" "Specific OUs and account IDs"
  case "$TARGET_KIND" in
    All*) TARGET_OUS=""; TARGET_ACCOUNTS="" ;;
    "Specific OUs") TARGET_ACCOUNTS="" ;;
    "Specific account IDs") TARGET_OUS="" ;;
  esac
  if [[ "$TARGET_KIND" == *OUs* ]]; then
    while :; do
      ask TARGET_OUS "OU IDs, comma-separated (ou-xxxx-xxxxxxxx)" "${TARGET_OUS:-}"; TARGET_OUS=$(csv "$TARGET_OUS")
      if [ -n "$TARGET_OUS" ] && valid_ids "$TARGET_OUS" '^(ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}|r-[0-9a-z]{4,32})$'; then break; fi
      [ "${NONINTERACTIVE:-0}" = 1 ] && die "set TARGET_OUS"; TARGET_OUS=""
    done
  fi
  if [[ "$TARGET_KIND" == *"account IDs"* ]]; then
    while :; do
      ask TARGET_ACCOUNTS "Account IDs, comma-separated" "${TARGET_ACCOUNTS:-}"; TARGET_ACCOUNTS=$(csv "$TARGET_ACCOUNTS")
      if [ -n "$TARGET_ACCOUNTS" ] && valid_ids "$TARGET_ACCOUNTS" '^[0-9]{12}$'; then break; fi
      [ "${NONINTERACTIVE:-0}" = 1 ] && die "set TARGET_ACCOUNTS"; TARGET_ACCOUNTS=""
    done
  fi
  while :; do
    ask EXCLUDE_ACCOUNTS "Account IDs to exclude, comma-separated (- for none)" "${EXCLUDE_ACCOUNTS:--}"
    EXCLUDE_ACCOUNTS=$(csv "$EXCLUDE_ACCOUNTS")
    if [ -z "$EXCLUDE_ACCOUNTS" ] || valid_ids "$EXCLUDE_ACCOUNTS" '^[0-9]{12}$'; then break; fi
    [ "${NONINTERACTIVE:-0}" = 1 ] && die "invalid EXCLUDE_ACCOUNTS"; EXCLUDE_ACCOUNTS=""
  done
  ask MAX_CONCURRENCY "Accounts to scan at the same time (they share the Bedrock quota)" "${MAX_CONCURRENCY:-3}"
  [[ "$MAX_CONCURRENCY" =~ ^([1-9]|1[0-9]|20)$ ]] || die "concurrency must be 1-20"
  ndef=n; [ "${NOTIFY_EACH:-false}" = true ] && ndef=y
  if yesno "Also email each account's report? (one Organization summary is always sent)" "$ndef"; then NOTIFY_EACH=true; else NOTIFY_EACH=false; fi
  if [ -z "${EXTERNAL_ID:-}" ] || [ "$EXTERNAL_ID" = not-used-in-single-account-mode ]; then
    EXTERNAL_ID="attackpath-$(python3 -c 'import secrets;print(secrets.token_hex(12))')"
  fi
  ok "scope: OUs [${TARGET_OUS:-all}] accounts [${TARGET_ACCOUNTS:-}] exclude [${EXCLUDE_ACCOUNTS:-none}], $MAX_CONCURRENCY at a time"
}

if [ "$MODE" != run ]; then
  info "Scope"
  org_questions
  info "Notification"
  while :; do
    ask EMAIL "Email for the report-ready message" "${EMAIL:-}"
    [[ "$EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] && break
    warn "that does not look like an email address"; EMAIL=""
    [ "${NONINTERACTIVE:-0}" = 1 ] && die "set EMAIL"
  done

  info "Schedule"
  CUR_SCHED=$(stack_param Schedule 2>/dev/null || true)
  [ -n "$CUR_SCHED" ] && note "Current schedule: $(stack_out ScheduleSummary 2>/dev/null || echo "$CUR_SCHED")"
  choose SCHEDULE "How often should the scan run?" 1 \
    "once      ${DIM}no schedule; run scans yourself with ./run-now.sh (turns a schedule off)${N}" \
    "daily" \
    "weekly    ${DIM}Sundays${N}" \
    "monthly   ${DIM}1st of the month${N}"
  SCHEDULE=${SCHEDULE%% *}
  if [ "$SCHEDULE" = once ] && [ -n "$CUR_SCHED" ] && [ "$CUR_SCHED" != none ]; then
    ok "the $CUR_SCHED schedule will be turned off"
  fi
  if [ "$SCHEDULE" != once ]; then
    ask TIMEZONE "Time zone" "${TIMEZONE:-Asia/Kolkata}"
    ask SCHEDULE_HOUR "Hour of day to start (0-23)" "${SCHEDULE_HOUR:-2}"
    [[ "$SCHEDULE_HOUR" =~ ^([0-9]|1[0-9]|2[0-3])$ ]] || die "hour must be 0-23"
    case $SCHEDULE in weekly) W=" (Sundays)";; monthly) W=" (1st of the month)";; *) W="";; esac
    ok "runs $SCHEDULE$W at ${SCHEDULE_HOUR}:00 $TIMEZONE"
  fi

  info "Prompt updates"
  if [ "$GH_REPO" != none ]; then
    note "The agent follows the assessment prompt in prompts/. Maintainers improve it"
    note "over time from what scans learn. Review the current prompt here:"
    link "https://github.com/$GH_REPO/blob/$GH_REF/prompts/assessment.md"
    link "https://github.com/$GH_REPO/blob/$GH_REF/prompts/runtime.md"
    note "History of changes:"
    link "https://github.com/$GH_REPO/commits/$GH_REF/prompts"
    note "Each report names the exact prompt commit it used."
    note "A prompt change cannot widen access: tools and the read-only role are fixed by this stack."
    DEF=n; [ "${PREV_PROMPT_SOURCE:-}" = github ] && DEF=y
    [ -n "${PROMPT_SOURCE:-}" ] && { [ "$PROMPT_SOURCE" = github ] && DEF=y || DEF=n; }
    if yesno "Pull the latest prompt from GitHub before every scan?" "$DEF"; then
      PROMPT_SOURCE=github
    else
      PROMPT_SOURCE=bundled; ok "using the prompt in this folder, frozen at $SRC_SHA"
    fi
  else
    PROMPT_SOURCE=bundled
    warn "this folder is not a GitHub clone, so the prompt in this folder is used as-is"
  fi
fi

if [ "$MODE" != run ]; then
  info "AI model (Amazon Bedrock)"
  note "Bedrock processes findings and settings only, never secrets."
  local_def=1; [ "${INFERENCE_SCOPE:-}" = regional ] && local_def=2
  choose SCOPE_PICK "Where may Bedrock process the scan data?" "$local_def" \
    "Global          ${DIM}any AWS Region; newest models, best capacity${N}" \
    "In-Region only  ${DIM}data stays in this geography (India for ap-south-1)${N}"
  case "$SCOPE_PICK" in Global*) INFERENCE_SCOPE=global ;; *) INFERENCE_SCOPE=regional ;; esac

  if [ -n "${USER_MODEL_ID:-}" ]; then
    MODEL_ID=$USER_MODEL_ID; CANDIDATES=("$MODEL_ID")
  else
    # Best model first: newest Opus, then newest Sonnet, for the chosen location.
    mapfile -t CANDIDATES < <(aws bedrock list-inference-profiles --region "${BEDROCK_REGION:-$REGION}" \
        --query "inferenceProfileSummaries[?status=='ACTIVE'].inferenceProfileId" --output text 2>/dev/null \
      | tr '\t' '\n' | python3 -c '
import re, sys
scope = sys.argv[1]
rows = []
for pid in (l.strip() for l in sys.stdin):
    m = re.match(r"^([a-z]+)\.anthropic\.claude-(opus|sonnet)-(\d+)(?:-(\d+))?(?:-\d{8})?(?:-v\d+(?::\d+)?)?$", pid)
    e = re.match(r"^([a-z]+)\.amazon\.(ergo)-(\d+)\.(\d+)$", pid)
    m = m or e
    if not m:
        continue
    geo, family, major, minor = m.group(1), m.group(2), int(m.group(3)), int(m.group(4) or 0)
    if minor > 9:  # a date, not a version
        minor = 0
    if (scope == "global") != (geo == "global"):
        continue
    rows.append(({"opus": 2, "sonnet": 1, "ergo": 0}[family], major, minor, pid))
shown = {2: 0, 1: 0, 0: 0}
for r in sorted(rows, reverse=True):  # newest Opus, Sonnet, then Ergo (older ones are fallbacks)
    if shown[r[0]] < (3 if r[0] == 2 else 2):
        shown[r[0]] += 1
        print(r[3])
' "$INFERENCE_SCOPE")
  fi
  [ "${#CANDIDATES[@]}" -gt 0 ] || die "no Claude Opus or Sonnet inference profile for '$INFERENCE_SCOPE' in ${BEDROCK_REGION:-$REGION}. Try the other inference location, or set MODEL_ID."

  # Show only the newest model of each family: an older Opus or Sonnet is never cheaper
  # or better than the newest one. Older ones are kept as silent fallbacks if the newest
  # one does not answer in this account.
  family() { case "$1" in *opus*) echo opus ;; *ergo*) echo ergo ;; *) echo sonnet ;; esac; }
  SHOWN=(); LABELS=()
  # Bedrock turns a model on by itself on first use (Opus 4.7 and later need no form),
  # so one tiny call is the only "enable" step. Test before asking, and offer only models
  # this account can really use; say why the others are missing.
  test_model() {
    aws bedrock-runtime converse --region "${BEDROCK_REGION:-$REGION}" --model-id "$1" \
      --messages '[{"role":"user","content":[{"text":"Reply with OK"}]}]' \
      --inference-config '{"maxTokens":5}' >/dev/null 2>"${TMPDIR:-/tmp}/bedrock.err"
  }
  model_label() {
    python3 -c '
import re, sys
from agent.cost import bedrock_prices
mid, first, dim, n, g = sys.argv[1], sys.argv[2] == "1", sys.argv[3], sys.argv[4], sys.argv[5]
(pi, po, _, _), _ = bedrock_prices(mid)
m = re.search(r"claude-(opus|sonnet)-(\d+)(?:-(\d))?(?!\d)", mid)
ver = (m.group(2) + ("." + m.group(3) if m.group(3) else "")) if m else ""
name = ("Claude " + m.group(1).title() + " " + ver) if m else mid
eg = re.search(r"amazon\.ergo-(\d+\.\d+)", mid)
if eg:
    name = "Amazon Ergo " + eg.group(1)
what = ("deepest analysis" if "opus" in mid else
        "fastest, lowest cost; open weights" if "ergo" in mid else "faster, about half the cost")
price = f"${pi:g} in / ${po:g} out per 1M tokens" if pi else "price unknown"
star = f"{g}★ recommended{n}  " if first else ""
print(f"{name:<18} {star}{dim}{what} · {price}{n}")
' "$1" "$2" "$DIM" "$N" "$G"
  }
  explain_error() { # short reason and what to do, from a Bedrock error
    python3 -c '
import re, sys
e = " ".join(sys.stdin.read().split())
e = re.sub(r"^aws: \[ERROR\]: An error occurred \((\w+)\) when calling the \w+ operation(?: \([^)]*\))?: ", r"\1: ", e)
hint = ""
if "not available for this account" in e or "AccessDenied" in e:
    hint = " -> ask AWS Support or your account team to enable this model for the account, or pick another."
elif "Throttl" in e or "Too many tokens" in e:
    hint = " -> the account quota for this model is 0 or too low; request a quota increase."
elif "ValidationException" in e:
    hint = " -> this model id is not usable here."
print((e[:400] + hint) if e else "no answer")
' <"${TMPDIR:-/tmp}/bedrock.err"
  }

  printf '  Checking which models this account can use'
  SHOWN=(); LABELS=(); MISSING=()
  for fam in opus sonnet ergo; do
    found=""; why=""
    for c in "${CANDIDATES[@]}"; do
      [ "$(family "$c")" = "$fam" ] || continue
      printf '.'
      if test_model "$c"; then found=$c; break; fi
      [ -n "$why" ] || why="$c: $(explain_error)"
    done
    if [ -n "$found" ]; then
      SHOWN+=("$found")
    elif [ -n "$why" ]; then
      MISSING+=("$why")
    fi
  done
  echo
  for m in "${MISSING[@]}"; do warn "not available: $m"; done
  [ "${#SHOWN[@]}" -gt 0 ] || die "no model answered. The person running setup needs bedrock:InvokeModel and, once, aws-marketplace:Subscribe; the account needs a valid payment method. Or try the other inference location."
  for c in "${SHOWN[@]}"; do
    LABELS+=("$(model_label "$c" "$([ "$c" = "${SHOWN[0]}" ] && echo 1 || echo 0)")")
  done
  DEF_IX=1
  if [ -n "${PREV_MODEL_ID:-}" ]; then
    for i in "${!SHOWN[@]}"; do [ "$(family "${SHOWN[$i]}")" = "$(family "$PREV_MODEL_ID")" ] && DEF_IX=$((i + 1)); done
  fi
  if [ "${#SHOWN[@]}" -gt 1 ]; then
    choose MODEL_PICK "Which model should the agent use?" "$DEF_IX" "${LABELS[@]}"
    for i in "${!LABELS[@]}"; do [ "${LABELS[$i]}" = "$MODEL_PICK" ] && MODEL_ID=${SHOWN[$i]}; done
  else
    MODEL_ID=${SHOWN[0]}
    ok "only one model is available for this account and location: $(model_label "$MODEL_ID" 0 | sed 's/\x1b\[[0-9;]*m//g')"
  fi
  BEST_TRIED=${CANDIDATES[0]}
  if [ "$(family "$MODEL_ID")" = "$(family "$BEST_TRIED")" ] && [ "$MODEL_ID" != "$BEST_TRIED" ]; then
    warn "using $MODEL_ID because $BEST_TRIED did not answer in this account"
  fi
  if [ "$INFERENCE_SCOPE" = regional ]; then
    BEST_GLOBAL=$(aws bedrock list-inference-profiles --region "${BEDROCK_REGION:-$REGION}" \
      --query "inferenceProfileSummaries[?starts_with(inferenceProfileId,'global.anthropic.claude-opus')].inferenceProfileId" \
      --output text 2>/dev/null | tr '\t' '\n' | sort -V | tail -1)
    ok "in-Region model: $MODEL_ID${BEST_GLOBAL:+ (newest Global model is $BEST_GLOBAL)}"
  else
    ok "model: $MODEL_ID"
  fi
  info "Budget"
  note "Maximum Bedrock spend for one account scan (all retries of that scan together)."
  note "At 80% the agent is told to finish; at 100% it stops and the report keeps what is done."
  if [ "${ORG_MODE:-false}" = true ] || [ "$(stack_param OrgMode 2>/dev/null || true)" = true ]; then
    note "In an Organization scan this limit applies to each account separately."
  fi
  budget_ok() { [[ "$1" =~ ^[0-9]+([.][0-9]{1,2})?$ ]] && awk -v v="$1" 'BEGIN { exit !(v >= 15) }'; }
  if [ -n "${MAX_BEDROCK_USD:-}" ] && ! budget_ok "$MAX_BEDROCK_USD"; then
    MAX_BEDROCK_USD=""   # an older deployment may have a lower or no limit
  fi
  while :; do
    ask MAX_BEDROCK_USD "Maximum Bedrock budget per account scan, in USD (minimum 15)" "${MAX_BEDROCK_USD:-20}"
    if budget_ok "$MAX_BEDROCK_USD"; then
      ok "budget: \$$MAX_BEDROCK_USD per account scan"
      break
    fi
    warn "enter an amount of at least 15, for example 20"; MAX_BEDROCK_USD=""
    [ "${NONINTERACTIVE:-0}" = 1 ] && die "MAX_BEDROCK_USD must be a number of at least 15"
  done
fi

if [ "$MODE" = new ] || [ "$MODE" = update ]; then
  info "Scope"
  ask SCAN_REGIONS 'Regions to scan ("auto" = every enabled Region that has resources)' "${SCAN_REGIONS:-auto}"

  info "Network"
  if [ -z "${SUBNET_IDS:-}" ]; then
    VPC_ID=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text 2>/dev/null | sed 's/^None$//')
    if [ -n "$VPC_ID" ]; then
      SUBNET_IDS=$(aws ec2 describe-subnets --filters "Name=vpc-id,Values=$VPC_ID" "Name=map-public-ip-on-launch,Values=true" \
        --query 'Subnets[].SubnetId' --output text | tr '\t' ',')
      ASSIGN_PUBLIC_IP=ENABLED
    fi
    if [ -n "${SUBNET_IDS:-}" ]; then
      ok "default VPC $VPC_ID, public subnets (task gets a public IP, no inbound rules)"
    else
      warn "no default VPC with public subnets. Give a VPC and subnets with internet access."
      ask VPC_ID "VPC ID" ""
      ask SUBNET_IDS "Subnet IDs, comma-separated" ""
      choose ASSIGN_PUBLIC_IP "Do these subnets reach the internet through NAT (private) or an internet gateway (public)?" 1 DISABLED ENABLED
    fi
  fi
  [ -n "${VPC_ID:-}" ] && [ -n "${SUBNET_IDS:-}" ] || die "a VPC and subnets are needed"
  net_check "$VPC_ID" "$SUBNET_IDS" "${ASSIGN_PUBLIC_IP:-ENABLED}"
fi

# ---------- member account role (Organization mode) ----------
SS_NAME="${STACK}-member-role"
OPPREFS='{"RegionConcurrencyType":"PARALLEL","MaxConcurrentPercentage":100,"FailureTolerancePercentage":100}'
CALLAS=(--call-as SELF)
ss_wait() {
  local st
  while :; do
    st=$(aws cloudformation describe-stack-set-operation --stack-set-name "$SS_NAME" --operation-id "$1" "${CALLAS[@]}" \
      --query StackSetOperation.Status --output text 2>/dev/null || echo UNKNOWN)
    case "$st" in SUCCEEDED) echo; return 0 ;; FAILED|STOPPED|UNKNOWN) echo; return 1 ;; *) printf '.'; sleep 10 ;; esac
  done
}
member_targets() { # one deployment-targets JSON per line
  python3 -c '
import json, sys
root, ous, accts = sys.argv[1], [x for x in sys.argv[2].split(",") if x], [x for x in sys.argv[3].split(",") if x]
if ous or not accts:
    print(json.dumps({"OrganizationalUnitIds": ous or [root]}))
if accts:
    print(json.dumps({"OrganizationalUnitIds": [root], "Accounts": accts, "AccountFilterType": "INTERSECTION"}))
' "$ORG_ROOT" "${TARGET_OUS:-}" "${TARGET_ACCOUNTS:-}"
}
write_member_commands() {
  local f=member-role-commands.sh hub_role
  hub_role=$(stack_out TaskRoleArn)
  {
    echo '#!/usr/bin/env bash'
    echo '# Run in CloudShell of the MANAGEMENT account (or a StackSets delegated administrator),'
    echo '# from a clone of this repo. Deploys the read-only scanner role to member accounts.'
    echo 'set -euo pipefail'
    echo "aws cloudformation create-stack-set --stack-set-name $SS_NAME --template-body file://infra/member-role.yaml \\"
    echo "  --parameters ParameterKey=HubRoleArn,ParameterValue=$hub_role ParameterKey=ExternalId,ParameterValue=$EXTERNAL_ID \\"
    echo "  --capabilities CAPABILITY_NAMED_IAM --permission-model SERVICE_MANAGED \\"
    echo "  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false"
    member_targets | while read -r t; do
      echo "aws cloudformation create-stack-instances --stack-set-name $SS_NAME --regions $REGION \\"
      echo "  --deployment-targets '$t' --operation-preferences '$OPPREFS'"
    done
  } > "$f"
  chmod +x "$f"
  warn "wrote ./$f. Run it in the management account, then start a scan with ./deploy.sh."
  warn "Or register this account as a StackSets delegated administrator and rerun ./deploy.sh."
}
deploy_member_role() {
  info "Deploying the read-only scanner role to member accounts (StackSet $SS_NAME)"
  [ "$ACCOUNT" != "${MGMT_ACCOUNT:-}" ] && CALLAS=(--call-as DELEGATED_ADMIN)
  local hub_role op t status=ok
  local -a params
  hub_role=$(stack_out TaskRoleArn)
  params=("ParameterKey=HubRoleArn,ParameterValue=$hub_role" "ParameterKey=ExternalId,ParameterValue=$EXTERNAL_ID")
  if aws cloudformation describe-stack-set --stack-set-name "$SS_NAME" "${CALLAS[@]}" >/dev/null 2>&1; then
    if op=$(aws cloudformation update-stack-set --stack-set-name "$SS_NAME" "${CALLAS[@]}" \
        --template-body file://infra/member-role.yaml --parameters "${params[@]}" --capabilities CAPABILITY_NAMED_IAM \
        --operation-preferences "$OPPREFS" --query OperationId --output text 2>/dev/null); then
      ss_wait "$op" || status=partial
    fi
  elif ! aws cloudformation create-stack-set --stack-set-name "$SS_NAME" "${CALLAS[@]}" \
      --description "Read-only role for the AWS Attack Path Agent hub in $ACCOUNT" \
      --template-body file://infra/member-role.yaml --parameters "${params[@]}" --capabilities CAPABILITY_NAMED_IAM \
      --permission-model SERVICE_MANAGED --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
      >/dev/null 2>"${TMPDIR:-/tmp}/ss.err"; then
    warn "could not create the StackSet from this account: $(head -c 300 "${TMPDIR:-/tmp}/ss.err")"
    write_member_commands
    return 0
  fi
  while read -r t; do
    [ -n "$t" ] || continue
    if op=$(aws cloudformation create-stack-instances --stack-set-name "$SS_NAME" "${CALLAS[@]}" \
        --deployment-targets "$t" --regions "$REGION" --operation-preferences "$OPPREFS" \
        --query OperationId --output text 2>/dev/null); then
      ss_wait "$op" || status=partial
    fi
  done < <(member_targets)
  if [ "$status" = ok ]; then ok "member role deployed (new accounts in these OUs get it automatically)"
  else warn "some member accounts did not get the role. See StackSet $SS_NAME in the CloudFormation console."; fi
  if [ -n "${MGMT_ACCOUNT:-}" ] && [ "$ACCOUNT" != "$MGMT_ACCOUNT" ]; then
    warn "StackSets never deploy to the management account ($MGMT_ACCOUNT). To scan it too, deploy"
    warn "infra/member-role.yaml there as a normal stack with HubRoleArn=$hub_role ExternalId=$EXTERNAL_ID"
  fi
}

# ---------- SNS email confirmation ----------
pending_subs() {
  aws sns list-subscriptions-by-topic --topic-arn "$(stack_out TopicArn)" \
    --query "Subscriptions[?SubscriptionArn=='PendingConfirmation'] | length(@)" --output text 2>/dev/null || echo 0
}
email_box() { # email_box "line" ...
  local w=66 l
  printf '%s\n' "${Y}╔$(printf '═%.0s' $(seq 1 $w))╗${N}"
  for l in "$@"; do printf "${Y}║${N} %-*s ${Y}║${N}\n" $((w - 2)) "$l"; done
  printf '%s\n' "${Y}╚$(printf '═%.0s' $(seq 1 $w))╝${N}"
}
confirm_email_now() {
  local email; email=$(stack_param NotificationEmail)
  [ "$(pending_subs)" = 0 ] && { ok "report emails go to $email (subscription confirmed)"; return 0; }
  echo
  email_box "ACTION NEEDED: confirm the report email" \
    "" \
    "1. Open the inbox of $email" \
    "2. Find the email 'AWS Notification - Subscription Confirmation'" \
    "   (check spam or junk too)" \
    "3. Click 'Confirm subscription'" \
    "" \
    "Without this click, no report email will arrive." \
    "The scan still runs, and reports are still saved in S3."
  [ "${NONINTERACTIVE:-0}" = 1 ] && return 0
  note "Waiting for the click (up to 10 minutes). Press Enter to skip waiting."
  local i
  for i in $(seq 1 60); do
    if [ "$(pending_subs)" = 0 ]; then echo; ok "email confirmed. Report emails will reach $email"; return 0; fi
    if read -r -t 10 _ <"$TTY"; then break; fi
    printf '.'
  done
  echo
  warn "not confirmed yet. Click the link any time before the scan ends (1-4 hours)."
  warn "Lost the email? Run ./deploy.sh, choose Reconfigure, and keep the same address to get a new one."
}

# New code gets a new, immutable image tag; otherwise keep the deployed one.
if [ "$MODE" = new ] || [ "$MODE" = update ]; then
  IMAGE_TAG=$SRC_SHA
else
  IMAGE_TAG=$(stack_param ImageTag); IMAGE_TAG=${IMAGE_TAG:-latest}
fi

# ---------- 3. deploy the stack ----------
if [ "$MODE" != run ]; then
  info "Deploying stack $STACK (2-4 minutes)"
  SCHED_PARAM=$SCHEDULE; [ "$SCHEDULE" = once ] && SCHED_PARAM=none
  aws cloudformation deploy --stack-name "$STACK" --template-file infra/template.yaml \
    --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset --tags app=attackpath-agent \
    --parameter-overrides \
      "NotificationEmail=$EMAIL" "Schedule=$SCHED_PARAM" "ScheduleHour=${SCHEDULE_HOUR:-2}" \
      "ScheduleTimezone=${TIMEZONE:-Asia/Kolkata}" "ModelId=$MODEL_ID" "InferenceScope=${INFERENCE_SCOPE:-global}" "BedrockRegion=${BEDROCK_REGION:-}" \
      "ScanRegions=${SCAN_REGIONS:-auto}" "PromptSource=$PROMPT_SOURCE" "PromptRepo=$GH_REPO" "PromptRef=$GH_REF" \
      "VpcId=$VPC_ID" "SubnetIds=$SUBNET_IDS" "AssignPublicIp=${ASSIGN_PUBLIC_IP:-ENABLED}" \
      "OrgMode=$ORG_MODE" "TargetOUs=${TARGET_OUS:-}" "TargetAccounts=${TARGET_ACCOUNTS:-}" \
      "ExcludeAccounts=${EXCLUDE_ACCOUNTS:-}" "MaxConcurrency=${MAX_CONCURRENCY:-3}" \
      "NotifyEachAccount=${NOTIFY_EACH:-false}" "ImageTag=$IMAGE_TAG" "MaxBedrockUSD=${MAX_BEDROCK_USD:-20}" "ExternalId=${EXTERNAL_ID:-not-used-in-single-account-mode}" >/dev/null
  ok "stack ready"
  if [ "$(pending_subs)" != 0 ]; then
    warn "AWS has sent a confirmation email to ${B}$EMAIL${N}. Check your inbox now."
  fi
  if [ "$ORG_MODE" = true ]; then deploy_member_role; fi
fi

BUCKET=$(stack_out ReportBucket)
PROJECT=$(stack_out BuildProject)
LOGGROUP=$(stack_out LogGroup)

# ---------- 4. build the image from this folder ----------
NEED_BUILD=0
[ "$MODE" = new ] || [ "$MODE" = update ] && NEED_BUILD=1
if [ "$NEED_BUILD" = 1 ] && aws ecr describe-images --repository-name "$(stack_out RepositoryUri | cut -d/ -f2-)" \
     --image-ids "imageTag=$IMAGE_TAG" >/dev/null 2>&1; then
  ok "image $IMAGE_TAG is already built"; NEED_BUILD=0
fi
if [ "$NEED_BUILD" = 1 ]; then
  info "Building the scanner image in CodeBuild from this folder ($SRC_SHA, about 5 minutes)"
  ZIP="${TMPDIR:-/tmp}/attackpath-source-$$.zip"
  python3 - "$ZIP" <<'PY'
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".venv", "node_modules", "work")]
        for f in files:
            z.write(os.path.join(root, f), os.path.relpath(os.path.join(root, f), "."))
PY
  aws s3 cp "$ZIP" "s3://$BUCKET/build/source.zip" --sse aws:kms --only-show-errors
  rm -f "$ZIP"
  BUILD_ID=$(aws codebuild start-build --project-name "$PROJECT" \
    --environment-variables-override "name=SOURCE_SHA,value=$SRC_SHA,type=PLAINTEXT" "name=IMAGE_TAG,value=$IMAGE_TAG,type=PLAINTEXT" --query build.id --output text)
  while :; do
    BS=$(aws codebuild batch-get-builds --ids "$BUILD_ID" --query 'builds[0].buildStatus' --output text)
    case "$BS" in
      IN_PROGRESS) printf '.'; sleep 15 ;;
      SUCCEEDED) echo; ok "image built"; break ;;
      *) echo; die "image build $BS. Logs: https://console.aws.amazon.com/codesuite/codebuild/projects/$PROJECT/history?region=$REGION" ;;
    esac
  done
fi

# ---------- 5. run now ----------
# A new deployment (or a code update) always starts its first scan right away, even
# when a schedule is set, so results do not wait for the next scheduled time.
# Set NO_RUN=1 to skip. Later, ./run-now.sh starts an extra scan at any time.
if [ "$(stack_param OrgMode)" = true ]; then ORG_MODE=true; fi
START=0
case "$MODE" in
  new|update|run) START=1 ;;
  reconfigure) if yesno "Start a scan now as well?" "n"; then START=1; fi ;;
esac
[ "${NO_RUN:-0}" = 1 ] && START=0
if [ "$START" = 1 ]; then
  info "Starting the first scan now"
  if ! ./run-now.sh | while IFS= read -r l; do echo "  $l"; done; then
    die "the scan did not start; the reason is above. Fix it, then run ./run-now.sh"
  fi
  if [ "$ORG_MODE" = true ]; then STARTED=org; else STARTED=1; fi
fi

# ---------- 6. summary ----------
echo
echo "${B}Setup complete.${N}"
echo
[ "${STARTED:-0}" = 1 ] && echo "  Scan      : running. It takes 1-4 hours and stops by itself."
if [ "${STARTED:-0}" = org ]; then
  echo "  Scan      : running, ${MAX_CONCURRENCY:-$(stack_param MaxConcurrency)} accounts at a time. Each takes 1-4 hours; tasks stop by themselves."
  echo "  Org report: s3://$BUCKET/org-reports/<run-id>/index.html (one email when all accounts are done)"
  echo "  One-off run on other accounts or OUs: ./run-now.sh --accounts 111122223333 --ous ou-xxxx-xxxxxxxx"
fi
echo "  Schedule  : $(stack_out ScheduleSummary)"
echo "  Reports   : s3://$BUCKET/reports/$ACCOUNT/<run-id>/report.html"
echo "  Console   : $(stack_out ReportsConsoleUrl)"
echo "  Email     : $(stack_param NotificationEmail)"
echo "  Live logs : aws logs tail $LOGGROUP --follow --region $REGION"
echo "  Run now   : ./run-now.sh   (any time, does not change the schedule)"
echo "  Change it : ./deploy.sh   Remove it: ./destroy.sh"
confirm_email_now
echo
echo "${B}Done. You can close CloudShell now.${N} The scan runs on its own and emails you when the report is ready."
