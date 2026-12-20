#!/usr/bin/env bash
# Remove the AWS Attack Path Agent stack. Reports in S3 are kept unless you
# pass --delete-reports and type the bucket name to confirm.
set -euo pipefail
STACK="${STACK_NAME:-attackpath-agent}"
export AWS_PAGER=""
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"

BUCKET=$(aws cloudformation describe-stacks --stack-name "$STACK" \
  --query "Stacks[0].Outputs[?OutputKey=='ReportBucket'].OutputValue" --output text 2>/dev/null || true)
[ -n "$BUCKET" ] || { echo "No stack named $STACK in $REGION."; exit 0; }

echo "This deletes stack $STACK in $REGION (ECR images, ECS, CodeBuild, SNS, schedule, roles)."
read -r -p "Type the stack name to confirm: " ans </dev/tty
[ "$ans" = "$STACK" ] || { echo "Stopped."; exit 1; }

aws cloudformation delete-stack --stack-name "$STACK"
aws cloudformation wait stack-delete-complete --stack-name "$STACK"
echo "Stack deleted. Reports are kept in s3://$BUCKET/ (they expire by the lifecycle rule)."

if [ "${1:-}" = "--delete-reports" ]; then
  echo "This permanently deletes every report in s3://$BUCKET. It cannot be undone."
  read -r -p "Type the bucket name to confirm: " ans </dev/tty
  [ "$ans" = "$BUCKET" ] || { echo "Reports kept."; exit 0; }
  aws s3 rm "s3://$BUCKET" --recursive --only-show-errors
  aws s3api delete-bucket --bucket "$BUCKET"
  echo "Bucket deleted."
fi
