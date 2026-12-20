#!/usr/bin/env bash
# Remove the AWS Attack Path Agent. Deletes the member-role StackSet (Organization mode)
# and the hub stack. Reports in S3 are kept unless you pass --delete-reports and type
# the bucket name to confirm.
set -euo pipefail
cd "$(dirname "$0")"
STACK="${STACK_NAME:-attackpath-agent}"
SS_NAME="${STACK}-member-role"
export AWS_PAGER=""
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"
TTY=/dev/tty; [ -r "$TTY" ] || TTY=/dev/stdin

BUCKET=$(aws cloudformation describe-stacks --stack-name "$STACK" \
  --query "Stacks[0].Outputs[?OutputKey=='ReportBucket'].OutputValue" --output text 2>/dev/null || true)
[ -n "$BUCKET" ] || { echo "No stack named $STACK in $REGION."; exit 0; }

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
MGMT=$(aws organizations describe-organization --query Organization.MasterAccountId --output text 2>/dev/null || true)
CALLAS=(--call-as SELF); [ -n "$MGMT" ] && [ "$ACCOUNT" != "$MGMT" ] && CALLAS=(--call-as DELEGATED_ADMIN)
HAS_SS=0
aws cloudformation describe-stack-set --stack-set-name "$SS_NAME" "${CALLAS[@]}" >/dev/null 2>&1 && HAS_SS=1

echo "This deletes stack $STACK in $REGION (ECR images, ECS, CodeBuild, Step Functions, SNS, schedule, roles)."
[ "$HAS_SS" = 1 ] && echo "It also removes the scanner role from every member account (StackSet $SS_NAME)."
read -r -p "Type the stack name to confirm: " ans <"$TTY"
[ "$ans" = "$STACK" ] || { echo "Stopped."; exit 1; }

wait_op() {
  local st
  while :; do
    st=$(aws cloudformation describe-stack-set-operation --stack-set-name "$SS_NAME" --operation-id "$1" "${CALLAS[@]}" \
      --query StackSetOperation.Status --output text 2>/dev/null || echo UNKNOWN)
    case "$st" in SUCCEEDED) echo; return 0 ;; FAILED|STOPPED|UNKNOWN) echo; return 1 ;; *) printf '.'; sleep 10 ;; esac
  done
}

if [ "$HAS_SS" = 1 ]; then
  echo "Removing member roles..."
  ROOT=$(aws organizations list-roots --query 'Roots[0].Id' --output text)
  REGIONS=$(aws cloudformation list-stack-instances --stack-set-name "$SS_NAME" "${CALLAS[@]}" \
    --query 'Summaries[].Region' --output text | tr '\t' '\n' | sort -u | tr '\n' ' ')
  if [ -n "${REGIONS// /}" ]; then
    # shellcheck disable=SC2086
    OP=$(aws cloudformation delete-stack-instances --stack-set-name "$SS_NAME" "${CALLAS[@]}" \
      --deployment-targets "{\"OrganizationalUnitIds\":[\"$ROOT\"]}" --regions $REGIONS --no-retain-stacks \
      --operation-preferences '{"RegionConcurrencyType":"PARALLEL","MaxConcurrentPercentage":100,"FailureTolerancePercentage":100}' \
      --query OperationId --output text)
    wait_op "$OP" || echo "Some member stacks were not deleted. Check StackSet $SS_NAME in the console."
  fi
  aws cloudformation delete-stack-set --stack-set-name "$SS_NAME" "${CALLAS[@]}" || \
    echo "StackSet $SS_NAME still has instances; delete them in the console, then the StackSet."
fi

aws cloudformation delete-stack --stack-name "$STACK"
aws cloudformation wait stack-delete-complete --stack-name "$STACK"
echo "Stack deleted. Reports are kept in s3://$BUCKET/ (they expire by the lifecycle rule)."

if [ "${1:-}" = "--delete-reports" ]; then
  echo "This permanently deletes every report in s3://$BUCKET. It cannot be undone."
  read -r -p "Type the bucket name to confirm: " ans <"$TTY"
  [ "$ans" = "$BUCKET" ] || { echo "Reports kept."; exit 0; }
  aws s3 rm "s3://$BUCKET" --recursive --only-show-errors
  aws s3api delete-bucket --bucket "$BUCKET"
  echo "Bucket deleted."
fi
