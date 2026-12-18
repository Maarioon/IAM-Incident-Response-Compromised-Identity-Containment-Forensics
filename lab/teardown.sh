#!/usr/bin/env bash
set -uo pipefail
USER=ci-deploy-bot
for k in $(aws iam list-access-keys --user-name "$USER" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
  aws iam delete-access-key --user-name "$USER" --access-key-id "$k"
done
for p in $(aws iam list-user-policies --user-name "$USER" --query 'PolicyNames[]' --output text); do
  aws iam delete-user-policy --user-name "$USER" --policy-name "$p"
done
aws iam remove-user-from-group --user-name "$USER" --group-name Ops-Support-Group
aws iam delete-user --user-name "$USER"
aws iam detach-group-policy --group-name Ops-Support-Group --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws iam delete-group --group-name Ops-Support-Group
