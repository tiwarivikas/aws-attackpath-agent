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
else
  [ -z "$ACCOUNTS$OUS$EXCLUDE" ] || echo "Note: --accounts/--ous/--exclude apply to Organization mode only; scanning this account."
  SUBNETS=$(param SubnetIds)
  OVERRIDES=()
  if [ "$FRESH" = 1 ]; then
    OVERRIDES=(--overrides '{"containerOverrides":[{"name":"scanner","environment":[{"name":"RESUME","value":"off"}]}]}')
  fi
  TASK=$(aws ecs run-task --cluster "$(out ClusterName)" --task-definition "$(out TaskDefinitionArn)" \
    --launch-type FARGATE --count 1 --started-by run-now \
    --network-configuration "awsvpcConfiguration={subnets=[$SUBNETS],securityGroups=[$(out SecurityGroupId)],assignPublicIp=$(param AssignPublicIp)}" \
    "${OVERRIDES[@]}" --query 'tasks[0].taskArn' --output text)
  [ -n "$TASK" ] && [ "$TASK" != None ] || { echo "Could not start the task." >&2; exit 1; }
  echo "Scan started: task ${TASK##*/}. It takes 1-4 hours and stops by itself."
fi
echo "Reports: $(out ReportsConsoleUrl)"
echo "You can close CloudShell; the report email arrives when the scan is done."
if [ "$FOLLOW" = 1 ]; then
  echo "Live log (Ctrl-C stops watching only):"
  aws logs tail "$LOGGROUP" --follow --since 1m
fi
