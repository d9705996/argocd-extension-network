#!/usr/bin/env bash
# Delete the local minikube profiles (only this extension's).
source "$(dirname "$0")/common.sh"
minikube delete -p "$PROFILE"
if minikube profile list -o json 2>/dev/null | grep -q "\"$PROFILE-edge\""; then
  minikube delete -p "$PROFILE-edge"
fi
