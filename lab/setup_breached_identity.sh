#!/usr/bin/env bash
# LAB ONLY. Creates the breached identity from the exercise in a disposable account.
set -euo pipefail
USER=ci-deploy-bot
aws iam create-group --group-name Ops-Support-Group >/dev/null 2>&1 || true
aws iam attach-group-policy --group-name Ops-Support-Group --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws iam create-user --user-name "$USER"
aws iam add-user-to-group --user-name "$USER" --group-name Ops-Support-Group
aws iam put-user-policy --user-name "$USER" --policy-name Legacy-Bot-Wildcard --policy-document '{
  "Version":"2012-10-17","Statement":[{"Sid":"OverlyBroadBotPermissions","Effect":"Allow","Action":["iam:*","ec2:*"],"Resource":"*"}]}'
echo "creating two keys (printed once; store them only in your password manager for the drill)"
aws iam create-access-key --user-name "$USER"
aws iam create-access-key --user-name "$USER"
