#!/usr/bin/env bash
# Start a scan right now, outside the schedule. The schedule is not changed.
#
#   ./run-now.sh                                   # same scope as the deployment
#   ./run-now.sh --accounts 111122223333,444455556666   # Organization mode: only these accounts
#   ./run-now.sh --ous ou-ab12-xxxxxxxx --exclude 777788889999
#   ./run-now.sh --follow                          # also stream the live log (Ctrl-C stops watching, not the scan)
#   ./run-now.sh --fresh                           # start a new scan; do not continue an unfinished one
#
# By default a scan continues the newest unfinished scan of the account (younger than
# ResumeMaxHours, default 24), so finished steps are not repeated.
#
# Works from CloudShell in the account and Region where ./deploy.sh ran. No clone of the
# repo is needed: the same steps are in the stack output "RunNowCommand".
set -euo pipefail
STACK="${STACK_NAME:-attackpath-agent}"
export AWS_PAGER=""
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
[ -n "$REGION" ] || { echo "Set AWS_REGION first" >&2; exit 1; }
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"

ACCOUNTS="" OUS="" EXCLUDE="" FOLLOW=0 FRESH=0
while [ $# -gt 0 ]; do
  case "$1" in
    --accounts) ACCOUNTS="$2"; shift 2 ;;
    --ous) OUS="$2"; shift 2 ;;
    --exclude) EXCLUDE="$2"; shift 2 ;;
    --follow) FOLLOW=1; shift ;;
    --fresh) FRESH=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
done

out()   { aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
param() { aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Parameters[?ParameterKey=='$1'].ParameterValue" --output text; }
aws cloudformation describe-stacks --stack-name "$STACK" >/dev/null 2>&1 || {
  echo "No deployment named $STACK in $REGION. Run ./deploy.sh first." >&2; exit 1; }

LOGGROUP=$(out LogGroup)
CLUSTER=$(out ClusterName)

# Wait until a scan task is really RUNNING. Report why it stopped if it never got there
# (no route to ECR, VPC Block Public Access, missing image, quota, ...).
wait_running() { # wait_running <task-arn | ""> <started-after-epoch> <execution-arn | "">
  local task=$1 since=$2 exec_arn=$3 st reason
  printf 'Waiting for the scan task to start'
  for _ in $(seq 1 30); do
    sleep 10; printf '.'
    if [ -z "$task" ]; then
      task=$(aws ecs list-tasks --cluster "$CLUSTER" --query 'taskArns' --output text | tr '\t' '\n' | head -1)
      [ "$task" = None ] && task=""
      if [ -z "$task" ]; then  # maybe it already stopped
        task=$(aws ecs list-tasks --cluster "$CLUSTER" --desired-status STOPPED --query 'taskArns' --output text \
          | tr '\t' '\n' | head -1); [ "$task" = None ] && task=""
        if [ -n "$task" ]; then
          st=$(aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$task" --query 'tasks[0].createdAt' --output text)
          [ "$(date -d "$st" +%s 2>/dev/null || echo 0)" -lt "$since" ] && task=""
        fi
      fi
      if [ -n "$exec_arn" ]; then
        st=$(aws stepfunctions describe-execution --execution-arn "$exec_arn" --query status --output text)
        if [ "$st" = FAILED ] || [ "$st" = ABORTED ] || [ "$st" = TIMED_OUT ]; then
          echo; echo "The Organization scan $st before a task ran:" >&2
          aws stepfunctions get-execution-history --execution-arn "$exec_arn" --reverse-order --max-items 5 \
            --query 'events[?contains(type,`Failed`)].[type,*.cause|[0]]' --output text >&2 || true
          return 1
        fi
      fi
      [ -n "$task" ] || continue
    fi
    read -r st reason < <(aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$task" \
      --query 'tasks[0].[lastStatus,stoppedReason]' --output text)
    case "$st" in
      RUNNING) echo " running."; return 0 ;;
      STOPPED|DEPROVISIONING)
        echo; echo "The scan task stopped before it ran: ${reason}" >&2
        aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$task" \
          --query 'tasks[0].containers[0].[reason,exitCode]' --output text >&2
        echo "Common causes: no internet route from the subnets, VPC Block Public Access, or the image is missing (run ./deploy.sh and choose UPDATE)." >&2
        return 1 ;;
    esac
  done
  echo; echo "The task is still starting after 5 minutes. Check: aws ecs describe-tasks --cluster $CLUSTER --tasks $task" >&2
  return 0
}
STARTED_AT=$(date +%s)
if [ "$(param OrgMode)" = true ]; then
  INPUT=$(python3 -c '
import json, sys
s = lambda v: [x.strip() for x in v.split(",") if x.strip()]
a, o, e = sys.argv[1:4]
d = {}
if a: d["accounts"] = s(a)
if o: d["ous"] = s(o)
if a or o:
    d.setdefault("accounts", []); d.setdefault("ous", [])
if e: d["exclude"] = s(e)
print(json.dumps(d))' "$ACCOUNTS" "$OUS" "$EXCLUDE")
  EXEC=$(aws stepfunctions start-execution --state-machine-arn "$(out OrgStateMachineArn)" \
    --name "manual-$(date -u +%Y%m%dT%H%M%S)" --input "$INPUT" --query executionArn --output text)
  echo "Organization scan started (scope: ${INPUT/\{\}/saved scope})."
  echo "Progress: https://console.aws.amazon.com/states/home?region=$REGION#/v2/executions/details/$EXEC"
  wait_running "" "$STARTED_AT" "$EXEC" || exit 1
else
  [ -z "$ACCOUNTS$OUS$EXCLUDE" ] || echo "Note: --accounts/--ous/--exclude apply to Organization mode only; scanning this account."
  SUBNETS=$(param SubnetIds)
  OVERRIDES=()
  if [ "$FRESH" = 1 ]; then
    OVERRIDES=(--overrides '{"containerOverrides":[{"name":"scanner","environment":[{"name":"RESUME","value":"off"}]}]}')
  fi
  TASK=$(aws ecs run-task --cluster "$CLUSTER" --task-definition "$(out TaskDefinitionArn)" \
    --launch-type FARGATE --count 1 --started-by run-now \
    --network-configuration "awsvpcConfiguration={subnets=[$SUBNETS],securityGroups=[$(out SecurityGroupId)],assignPublicIp=$(param AssignPublicIp)}" \
    "${OVERRIDES[@]}" --query 'tasks[0].taskArn' --output text)
  [ -n "$TASK" ] && [ "$TASK" != None ] || { echo "Could not start the task." >&2; exit 1; }
  wait_running "$TASK" "$STARTED_AT" "" || exit 1
  echo "Scan running: task ${TASK##*/}. It takes 1-4 hours and stops by itself."
fi
echo "Reports: $(out ReportsConsoleUrl)"
echo "You can close CloudShell; the report email arrives when the scan is done."
if [ "$FOLLOW" = 1 ]; then
  echo "Live log (Ctrl-C stops watching only):"
  aws logs tail "$LOGGROUP" --follow --since 1m
fi
