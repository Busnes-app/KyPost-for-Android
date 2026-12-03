#!/usr/bin/env bash
# Dismiss the CI PIN keyguard on the disposable emulator exactly as ci.yml does, and prove it holds.
export ANDROID_SERIAL="${ANDROID_SERIAL:-emulator-5554}"
exec sh "$(dirname "$0")/ci-keyguard.sh" unlock
