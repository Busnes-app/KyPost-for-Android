# shellcheck shell=sh
# Source this: `adb` with a time limit. A frozen emulator never answers, and an adb call without a
# limit then waits until the job's own timeout (queue run 51314558260: `adb logcat -d`, 40 minutes).
# ADB_LIMIT sets the seconds for calls that need more. A call that is cut off ends with 124 or 137.
adb() {
  if command -v timeout > /dev/null 2>&1; then timeout -k 5 "${ADB_LIMIT:-60}" adb "$@"; else command adb "$@"; fi
}
