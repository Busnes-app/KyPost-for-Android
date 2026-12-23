#!/usr/bin/env bash
# Runs a device step of ci.yml, and once more only when the emulator was at fault, never the tests:
#   - the adb connection was lost during the run (ci_repeat_decision.py; #385), or
#   - for `gate` only: Android killed the app because Play services died under it (#364).
# A leg gets ONE repeat in total, whichever step and reason; every other failure is final at once.
# An emulator that no longer answers ends the leg at once and is killed.
#   ci-repeat.sh gate|suite|prompts|screenshots <command...>
#   ci-repeat.sh alive     exit 1 if the emulator no longer answers
# The first run's logs stay in /tmp/first-run, the last run's logcat is /tmp/logcat.txt.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=scripts/ci-adb.sh
. "$here/ci-adb.sh"
step=${1:?step}; shift
tmp=${CI_REPEAT_TMP:-/tmp}
wait=${CI_REPEAT_WAIT:-45}
log=$tmp/logcat.txt first=$tmp/first-run repeated=$tmp/repeated.txt gone=$tmp/emulator-gone
results=app/build/outputs/androidTest-results/connected
# Not a Gradle test run: the results there belong to the step before.
[ "$step" != screenshots ] || results=$tmp/no-results

answers() { [ "$(ADB_LIMIT=${CI_REPEAT_PROBE:-10} adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; }
wait_until_it_answers() {
  local end=$((SECONDS + wait))
  until answers; do [ "$SECONDS" -lt "$end" ] || return 1; sleep 1; done
}
# adb numbers its connections: another number means that the earlier connection was lost.
connection() { ADB_LIMIT=10 adb devices -l 2>/dev/null | sed -n 's/^emulator-.*transport_id:\([0-9]*\).*/\1/p' | head -1; }

# Sets $evidence when adb itself shows the loss. Ends the leg when the emulator does not come back.
check_emulator() {
  local after
  evidence=
  [ ! -e "$gone" ] || exit 1
  if ! wait_until_it_answers; then
    evidence="adb got no answer until it was restarted"
    ADB_LIMIT=15 adb kill-server
    ADB_LIMIT=15 adb start-server
    if ! wait_until_it_answers; then
      touch "$gone"
      echo "::error title=Emulator gone::The emulator stopped answering ($step) and an adb restart did not help. The leg ends here; this is not a test result."
      # The runner action's own `adb emu kill` would wait for the frozen emulator too.
      pkill -9 -f qemu-system
      exit 1
    fi
  fi
  after=$(connection)
  if [ -z "$evidence" ] && [ -n "${before:-}" ] && [ "$before" != "$after" ]; then
    evidence="adb connection $before was replaced by ${after:-none}"
  fi
}

run() {
  mark="$step-$$-$SECONDS-$RANDOM"
  rm -rf "$results"
  before=$(connection)
  adb shell log -t CiRepeat "$mark"
  "$@"
}

if [ "$step" = alive ]; then check_emulator; exit 0; fi

run "$@" && exit 0
status=$?
check_emulator
ADB_LIMIT=120 adb logcat -d > "$log" 2>/dev/null
if [ -e "$repeated" ]; then
  echo "$step failed. This leg has had its one repeat ($(cat "$repeated")), so the failure is final." >&2
  exit "$status"
fi
# ci-screenshots.sh ends with 3 on an error of the app or its pictures.
if [ "$step" = screenshots ] && [ "$status" = 3 ]; then exit "$status"; fi
if ! reason=$(python3 -I "$here/ci_repeat_decision.py" "$step" "$mark" "$log" "$results" "$evidence"); then
  echo "$step failed and is not repeated: $reason" >&2
  exit "$status"
fi

message="The emulator failed during '$step', not a test: $reason. Repeating the whole step, once per leg."
echo "$reason" > "$repeated"
echo "::warning title=Device step repeated::$message"
echo "**Device step repeated.** $message The first run's logs are in this leg's \`androidTest-results\` artifact under \`first-run\`." >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
mkdir -p "$first"
cp "$log" "$first/logcat.txt"
echo "$message" > "$first/reason.txt"
[ ! -d "$results" ] || mv "$results" "$first/results"
# A test that was cut off could not put its settings back (LargeFontNarrowScreen, FollowSystemThemeTest).
adb shell wm size reset
adb shell settings put system font_scale 1.0
adb shell cmd uimode night no
for package in $(adb shell pm list packages org.kysecurity.mail | tr -d '\r' | sed 's/^package://'); do adb shell pm clear "$package"; done

run "$@"
status=$?
echo "The repeated $step ended with exit code $status."
[ "$status" = 0 ] && exit 0
check_emulator
ADB_LIMIT=120 adb logcat -d > "$log" 2>/dev/null
exit "$status"
