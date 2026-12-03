#!/bin/sh
# Keeps the CI emulator's PIN keyguard down. Used by ci.yml's instrumented job, by
# vault-crash-check.sh and by dev-keyguard-down.sh. POSIX sh: ci.yml runs it under dash.
#   unlock  lock the screen on purpose, enter the PIN, and require the keyguard to stay down
#   watch   background poller for the suite: re-enter the PIN whenever the keyguard is back
# 1234 is the disposable emulator's PIN, set by ci.yml's `locksettings set-pin`; it guards nothing.
set -u
PIN=1234

keyguard() { adb shell dumpsys activity activities 2>/dev/null | grep -o "mKeyguardShowing=[a-z]*" | head -1; }

# Down means a resumed activity too: a dismissed keyguard is not yet a system that resumes
# activities (see the ci.yml comment on the run that went green only by accident).
down() {
  acts=$(adb shell dumpsys activity activities 2>/dev/null)
  printf '%s\n' "$acts" | grep -q "mKeyguardShowing=false" && printf '%s\n' "$acts" | grep -qE "ResumedActivity: ActivityRecord"
}

enter_pin() {
  adb shell input keyevent 224
  adb shell wm dismiss-keyguard
  # Swipe up the middle of the REAL display to raise the PIN bouncer. The CI AVD is 320x640, so
  # the fixed `input swipe 540 1600 540 400` this replaces landed off screen: run 47117393060's
  # watcher made 219 repairs in 37 minutes and none took.
  size=$(adb shell wm size 2>/dev/null | tail -n 1 | sed 's/.*: //' | tr -d '\r')
  case "$size" in
    [0-9]*x[0-9]*) w=${size%x*}; h=${size#*x}; adb shell input swipe $((w / 2)) $((h * 4 / 5)) $((w / 2)) $((h / 5)) 300 ;;
    *) echo "wm size unreadable: '$size'" >&2 ;;
  esac
  sleep 1
  # Clear digits an earlier attempt left in the field, so they never make a wrong attempt.
  adb shell input keyevent 67 67 67 67 67 67 67 67
  adb shell input text "$PIN"
  adb shell input keyevent 66
  sleep 2
}

unlock() {
  # `stayon true` writes stay_on_while_plugged_in=15 (AC|USB|wireless|dock), a superset of 7. The
  # timeout is the half that does not depend on how the AVD reports its power source.
  adb shell svc power stayon true
  adb shell settings put system screen_off_timeout 1800000
  # LOCK FIRST, THEN UNLOCK. `locksettings set-pin` arms the keyguard asynchronously; on API 34 it
  # appeared 10-15 s after the old loop had read "mKeyguardShowing=false" and moved on (watch
  # traces of runs 47117393060, 47130969203, 47153691788). A keyguard that has not arrived yet is
  # not a dismissed one. SLEEP locks a secure keyguard at once, so the PIN below has a real target.
  adb shell input keyevent 223
  sleep 1
  adb shell input keyevent 224
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(keyguard)" = mKeyguardShowing=true ] && break
    sleep 1
  done
  echo "after the deliberate lock: $(keyguard)"
  # At most 10 PIN attempts. Down must HOLD for three reads 5 s apart, not be seen once.
  tries=0
  held=0
  while [ "$tries" -lt 10 ]; do
    if down; then
      held=$((held + 1))
      [ "$held" -ge 3 ] && { echo "keyguard down and held after $tries PIN attempt(s)"; return 0; }
      sleep 5
    else
      held=0
      tries=$((tries + 1))
      enter_pin
    fi
  done
  echo "THE KEYGUARD WOULD NOT STAY DOWN after $tries PIN attempts." >&2
  adb shell dumpsys activity activities 2>/dev/null | grep -iE "mKeyguardShowing|isKeyguardShowing|ResumedActivity" | head -5 >&2
  adb shell dumpsys power 2>/dev/null | grep -oE "mWakefulness=[a-zA-Z]+" | head -1 >&2
  adb shell wm size >&2
  adb logcat -d 2>/dev/null | grep -iE "KeyguardViewMediator|LockSettingsService|Bouncer|lockout" | tail -20 >&2
  return 1
}

# Bounded rather than killed: 220 polls at 10 s is ~37 minutes against the 45-minute job timeout.
# Input is injected only while mKeyguardShowing=true, when every UI test is already doomed.
# The same poll stops another app's "Application Not Responding" dialog: its window holds focus
# and every later Espresso test fails with RootViewWithoutFocusException (PR #290 runs 41304879516
# and 41310491826). This app is never stopped, so a real ANR here still fails the run.
watch() {
  for _ in $(seq 1 220); do
    k=$(keyguard)
    wake=$(adb shell dumpsys power 2>/dev/null | grep -o "mWakefulness=[a-zA-Z][a-zA-Z]*" | head -1)
    printf "%s %s %s\n" "$(date -u +%H:%M:%S)" "$k" "$wake"
    case "$k" in
      *=true) printf "%s REPAIRING: keyguard is up, entering the PIN\n" "$(date -u +%H:%M:%S)"; enter_pin > /dev/null 2>&1 ;;
    esac
    f=$(adb shell dumpsys window displays 2>/dev/null | grep -o "mCurrentFocus=Window{[^}]*Not Responding: [A-Za-z0-9._]*" | head -1)
    case "$f" in
      *"Not Responding: "*)
        p=${f##*Not Responding: }
        case "$p" in
          org.kysecurity.*) ;;
          *) printf "%s REPAIRING: %s is not responding and holds focus, stopping it\n" "$(date -u +%H:%M:%S)" "$p"; adb shell am force-stop "$p" > /dev/null 2>&1 ;;
        esac ;;
    esac
    sleep 10
  done
}

case "${1:-}" in
  unlock) unlock ;;
  watch) watch ;;
  *) echo "usage: $0 unlock|watch" >&2; exit 2 ;;
esac
