#!/usr/bin/env bash
# AWS Attack Path Agent: one-command setup from AWS CloudShell.
#
#   git clone https://github.com/tiwarivikas/aws-attackpath-agent && cd aws-attackpath-agent && ./deploy.sh
#
# What it does, in this account only:
#   1. Asks a few questions (email, schedule, prompt updates).
#   2. Deploys one CloudFormation stack (S3, ECR, CodeBuild, ECS, SNS, Scheduler).
#   3. Builds the scanner image with CodeBuild from THIS folder (no prebuilt image).
#   4. Starts a Fargate task. The task stops by itself when the report is in S3.
# CloudShell can be closed as soon as the script prints the report location.
#
# Every answer can be preset with an env var (EMAIL, SCHEDULE, SCHEDULE_HOUR, TIMEZONE,
# PROMPT_SOURCE, MODEL_ID, SCAN_REGIONS, SUBNET_IDS, VPC_ID, ASSIGN_PUBLIC_IP).
# NONINTERACTIVE=1 takes the presets or defaults without asking.
set -euo pipefail
cd "$(dirname "$0")"

STACK="${STACK_NAME:-attackpath-agent}"
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
[ -n "$REGION" ] || { echo "Set AWS_REGION first, for example: export AWS_REGION=ap-south-1" >&2; exit 1; }
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION" AWS_PAGER=""

B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; RD=$'\e[31m'; N=$'\e[0m'
info() { printf '%s==>%s %s\n' "$B" "$N" "$*"; }
ok()   { printf '%s ok%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s  !%s %s\n' "$Y" "$N" "$*"; }
die()  { printf '%sERROR:%s %s\n' "$RD" "$N" "$*" >&2; exit 1; }
TTY=/dev/tty; [ -r "$TTY" ] || TTY=/dev/stdin

# ask VAR "question" default  -> preset env value wins over default
ask() {
  local __v=$1 q=$2 def ans
  def=${!1:-${3:-}}
  if [ "${NONINTERACTIVE:-0}" = 1 ]; then printf -v "$__v" '%s' "$def"; return; fi
  read -r -p "  $q${def:+ [$def]}: " ans <"$TTY" || true
  printf -v "$__v" '%s' "${ans:-$def}"
}
# choose VAR "question" default-index opt1 opt2 ...
choose() {
  local __v=$1 q=$2 def=$3; shift 3
  local opts=("$@") i ans
  if [ -n "${!__v:-}" ]; then
    for i in "${opts[@]}"; do [ "$i" = "${!__v}" ] && return; done
  fi
  if [ "${NONINTERACTIVE:-0}" = 1 ]; then printf -v "$__v" '%s' "${opts[$((def-1))]}"; return; fi
  echo "  $q"
  for i in "${!opts[@]}"; do echo "    $((i+1))) ${opts[$i]}"; done
  read -r -p "  Choose [${def}]: " ans <"$TTY" || true
  ans=${ans:-$def}
  [[ "$ans" =~ ^[0-9]+$ ]] && [ "$ans" -ge 1 ] && [ "$ans" -le "${#opts[@]}" ] || die "invalid choice: $ans"
  printf -v "$__v" '%s' "${opts[$((ans-1))]}"
}
yesno() { local a; ask a "$1 (y/n)" "$2"; [[ "$a" =~ ^[Yy] ]]; }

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
echo "  The scanner is read-only. It reads configuration and permissions in this"
echo "  account and never changes them. Setup itself creates the stack above."
yesno "Is this the right account to assess?" "y" || die "stopped. Switch account or Region and run again."

# GitHub repo of this clone, for the prompt auto-update option.
ORIGIN=$(git remote get-url origin 2>/dev/null || true)
GH_REPO=none; GH_REF=main
if [[ "$ORIGIN" =~ github\.com[:/]([^/]+)/([^/]+)$ ]]; then
  GH_REPO="${BASH_REMATCH[1]}/${BASH_REMATCH[2]%.git}"
  GH_REF=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)
  [ "$GH_REF" = HEAD ] && GH_REF=main
fi
SRC_SHA=$(git rev-parse --short=12 HEAD 2>/dev/null || echo local)
[ -n "$(git status --porcelain 2>/dev/null || true)" ] && SRC_SHA="${SRC_SHA}-modified"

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
    echo "  Prompt   : $(stack_param PromptSource) $( [ "$(stack_param PromptSource)" = github ] && stack_param PromptRepo )"
    echo "  Reports  : s3://$(stack_out ReportBucket)/reports/"
    choose ACTION "What do you want to do?" 1 \
      "Use the existing deployment and run a scan now" \
      "Reconfigure email, schedule or prompt updates" \
      "Update the scanner code from this folder and reconfigure" \
      "Exit"
    case "$ACTION" in
      Use*)         MODE=run ;;
      Reconfigure*) MODE=reconfigure ;;
      Update*)      MODE=update ;;
      *)            exit 0 ;;
    esac
    # Prefill answers from the deployed stack.
    EMAIL=${EMAIL:-$(stack_param NotificationEmail)}
    SCHEDULE=${SCHEDULE:-$(stack_param Schedule)}; [ "$SCHEDULE" = none ] && SCHEDULE=once
    SCHEDULE_HOUR=${SCHEDULE_HOUR:-$(stack_param ScheduleHour)}
    TIMEZONE=${TIMEZONE:-$(stack_param ScheduleTimezone)}
    PREV_PROMPT_SOURCE=$(stack_param PromptSource)
    MODEL_ID=${MODEL_ID:-$(stack_param ModelId)}
    BEDROCK_REGION=${BEDROCK_REGION:-$(stack_param BedrockRegion)}
    SCAN_REGIONS=${SCAN_REGIONS:-$(stack_param ScanRegions)}
    VPC_ID=${VPC_ID:-$(stack_param VpcId)}
    SUBNET_IDS=${SUBNET_IDS:-$(stack_param SubnetIds)}
    ASSIGN_PUBLIC_IP=${ASSIGN_PUBLIC_IP:-$(stack_param AssignPublicIp)}
    ;;
esac

# ---------- 2. questions ----------
if [ "$MODE" != run ]; then
  info "Notification"
  while :; do
    ask EMAIL "Email for the report-ready message" "${EMAIL:-}"
    [[ "$EMAIL" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] && break
    warn "that does not look like an email address"; EMAIL=""
    [ "${NONINTERACTIVE:-0}" = 1 ] && die "set EMAIL"
  done

  info "Schedule"
  choose SCHEDULE "How often should the scan run?" 1 once daily weekly monthly
  if [ "$SCHEDULE" != once ]; then
    ask TIMEZONE "Time zone" "${TIMEZONE:-Asia/Kolkata}"
    ask SCHEDULE_HOUR "Hour of day to start (0-23)" "${SCHEDULE_HOUR:-2}"
    [[ "$SCHEDULE_HOUR" =~ ^([0-9]|1[0-9]|2[0-3])$ ]] || die "hour must be 0-23"
    case $SCHEDULE in weekly) W=" (Sundays)";; monthly) W=" (1st of the month)";; *) W="";; esac
    ok "runs $SCHEDULE$W at ${SCHEDULE_HOUR}:00 $TIMEZONE"
  fi

  info "Prompt updates"
  if [ "$GH_REPO" != none ]; then
    echo "  The agent follows the assessment prompt in prompts/. Maintainers improve it"
    echo "  over time from what scans learn. Review the current prompt here:"
    echo "    https://github.com/$GH_REPO/blob/$GH_REF/prompts/assessment.md"
    echo "    https://github.com/$GH_REPO/blob/$GH_REF/prompts/runtime.md"
    echo "  History of changes: https://github.com/$GH_REPO/commits/$GH_REF/prompts"
    echo "  Each report names the exact prompt commit it used."
    echo "  A prompt change cannot widen access: tools and the read-only role are fixed by this stack."
    DEF=n; [ "${PREV_PROMPT_SOURCE:-}" = github ] && DEF=y
    [ -n "${PROMPT_SOURCE:-}" ] && { [ "$PROMPT_SOURCE" = github ] && DEF=y || DEF=n; }
    if yesno "Pull the latest prompt from GitHub at the start of every scan?" "$DEF"; then
      PROMPT_SOURCE=github
    else
      PROMPT_SOURCE=bundled; ok "using the prompt in this folder, frozen at $SRC_SHA"
    fi
  else
    PROMPT_SOURCE=bundled
    warn "this folder is not a GitHub clone, so the prompt in this folder is used as-is"
  fi
fi

if [ "$MODE" = new ] || [ "$MODE" = update ]; then
  info "Model"
  if [ -z "${MODEL_ID:-}" ]; then
    mapfile -t PROFILES < <(aws bedrock list-inference-profiles --region "${BEDROCK_REGION:-$REGION}" \
      --query "inferenceProfileSummaries[?contains(inferenceProfileId,'opus')].inferenceProfileId" \
      --output text 2>/dev/null | tr '\t' '\n' | grep . | sort -r || true)
    if [ "${#PROFILES[@]}" -gt 0 ]; then
      # Prefer the newest Opus; the list is sorted so newer versions come first.
      PICK=1
      for i in "${!PROFILES[@]}"; do [[ "${PROFILES[$i]}" == *opus-5-5* ]] && { PICK=$((i+1)); break; }; done
      choose MODEL_ID "Bedrock model (inference profile)" "$PICK" "${PROFILES[@]}"
    else
      ask MODEL_ID "Bedrock model or inference profile ID (none found automatically)" ""
    fi
  fi
  [ -n "$MODEL_ID" ] || die "a Bedrock model ID is needed"
  printf '  Testing Bedrock access to %s ... ' "$MODEL_ID"
  if aws bedrock-runtime converse --region "${BEDROCK_REGION:-$REGION}" --model-id "$MODEL_ID" \
      --messages '[{"role":"user","content":[{"text":"Reply with OK"}]}]' \
      --inference-config '{"maxTokens":5}' >/dev/null 2>"${TMPDIR:-/tmp}/bedrock.err"; then
    echo "${G}ok${N}"
  else
    echo "${RD}failed${N}"; cat "${TMPDIR:-/tmp}/bedrock.err" >&2
    die "enable access to this model in the Bedrock console (Model access), or set MODEL_ID / BEDROCK_REGION"
  fi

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
fi

# ---------- 3. deploy the stack ----------
if [ "$MODE" != run ]; then
  info "Deploying stack $STACK (2-4 minutes)"
  SCHED_PARAM=$SCHEDULE; [ "$SCHEDULE" = once ] && SCHED_PARAM=none
  aws cloudformation deploy --stack-name "$STACK" --template-file infra/template.yaml \
    --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --tags app=attackpath-agent \
    --parameter-overrides \
      "NotificationEmail=$EMAIL" "Schedule=$SCHED_PARAM" "ScheduleHour=${SCHEDULE_HOUR:-2}" \
      "ScheduleTimezone=${TIMEZONE:-Asia/Kolkata}" "ModelId=$MODEL_ID" "BedrockRegion=${BEDROCK_REGION:-}" \
      "ScanRegions=${SCAN_REGIONS:-auto}" "PromptSource=$PROMPT_SOURCE" "PromptRepo=$GH_REPO" "PromptRef=$GH_REF" \
      "VpcId=$VPC_ID" "SubnetIds=$SUBNET_IDS" "AssignPublicIp=${ASSIGN_PUBLIC_IP:-ENABLED}" >/dev/null
  ok "stack ready"
fi

BUCKET=$(stack_out ReportBucket)
CLUSTER=$(stack_out ClusterName)
TASKDEF=$(stack_out TaskDefinitionArn)
SG=$(stack_out SecurityGroupId)
PROJECT=$(stack_out BuildProject)
LOGGROUP=$(stack_out LogGroup)
SUBNETS=$(stack_param SubnetIds)
PUBIP=$(stack_param AssignPublicIp)

# ---------- 4. build the image from this folder ----------
NEED_BUILD=0
[ "$MODE" = new ] || [ "$MODE" = update ] && NEED_BUILD=1
if [ "$NEED_BUILD" = 0 ] && ! aws ecr describe-images --repository-name "$(stack_out RepositoryUri | cut -d/ -f2-)" \
     --image-ids imageTag=latest >/dev/null 2>&1; then NEED_BUILD=1; fi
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
    --environment-variables-override "name=SOURCE_SHA,value=$SRC_SHA,type=PLAINTEXT" --query build.id --output text)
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
RUN_NOW=y
if [ "$MODE" = reconfigure ]; then RUN_NOW=n; fi
if [ "$MODE" = run ] || yesno "Start a scan now?" "$RUN_NOW"; then
  info "Starting the scan on Fargate"
  TASK=$(aws ecs run-task --cluster "$CLUSTER" --task-definition "$TASKDEF" --launch-type FARGATE --count 1 \
    --started-by deploy.sh \
    --network-configuration "awsvpcConfiguration={subnets=[$SUBNETS],securityGroups=[$SG],assignPublicIp=$PUBIP}" \
    --query 'tasks[0].taskArn' --output text)
  [ -n "$TASK" ] && [ "$TASK" != None ] || die "could not start the task"
  ok "task ${TASK##*/} started"
  STARTED=1
fi

# ---------- 6. summary ----------
echo
echo "${B}Done. You can close CloudShell now.${N}"
echo
[ "${STARTED:-0}" = 1 ] && echo "  Scan      : running. It takes 1-4 hours and stops by itself."
echo "  Schedule  : $(stack_out ScheduleSummary)"
echo "  Reports   : s3://$BUCKET/reports/$ACCOUNT/<run-id>/report.html"
echo "  Console   : $(stack_out ReportsConsoleUrl)"
echo "  Email     : $(stack_param NotificationEmail)"
SUBS=$(aws sns list-subscriptions-by-topic --topic-arn "$(stack_out TopicArn)" --query "Subscriptions[?SubscriptionArn=='PendingConfirmation'] | length(@)" --output text 2>/dev/null || echo 0)
[ "$SUBS" != 0 ] && warn "confirm the subscription email from AWS Notifications, or the report email will not arrive"
echo "  Live logs : aws logs tail $LOGGROUP --follow --region $REGION"
echo "  Change it : ./deploy.sh   Remove it: ./destroy.sh"
