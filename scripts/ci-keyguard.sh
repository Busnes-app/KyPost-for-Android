#!/bin/sh
# Keeps the CI emulator's PIN keyguard down. Used by ci.yml's instrumented job, by
# vault-crash-check.sh and by dev-keyguard-down.sh. POSIX sh: ci.yml runs it under dash.
# `unlock` must run first: it installs keyguard-pin-device.sh, which `watch` and KeyguardGuard use.
#   unlock  lock the screen on purpose, enter the PIN, and require the keyguard to stay down
#   watch   background poller for the suite: re-enter the PIN whenever the keyguard is back
# 1234 is the disposable emulator's PIN, set by ci.yml's `locksettings set-pin`; it guards nothing.
set -u
. "$(dirname "$0")/ci-adb.sh"
PIN=1234

keyguard() { adb shell dumpsys activity activities 2>/dev/null | grep -o "mKeyguardShowing=[a-z]*" | head -1; }

# Down means a resumed activity too: a dismissed keyguard is not yet a system that resumes
# activities (see the ci.yml comment on the run that went green only by accident).
down() {
  acts=$(adb shell dumpsys activity activities 2>/dev/null)
  printf '%s\n' "$acts" | grep -q "mKeyguardShowing=false" && printf '%s\n' "$acts" | grep -qE "ResumedActivity: ActivityRecord"
}

# The PIN entry itself runs on the device, so the test listener KeyguardGuard can call the same
# code and both callers share one lock: scripts/keyguard-pin-device.sh.
enter_pin() {
  adb shell sh /data/local/tmp/keyguard-pin-device.sh "$PIN"
}

# Dismisses another app's "Application Not Responding" dialog while never touching org.kysecurity.*.
# Persistent system processes such as com.android.systemui ignore `am force-stop`, leaving their
# ANR dialog focused for the rest of the run (every later Espresso test then fails with
# RootViewWithoutFocusException). When force-stop leaves the dialog focused, tap its Wait button
# (android:id/aerr_wait) so SystemUI stays up without re-arming the keyguard; fall back to Close
# (android:id/aerr_close) or DPAD_DOWN + ENTER.
dismiss_anr() {
  f=$(adb shell dumpsys window displays 2>/dev/null | grep -o "mCurrentFocus=Window{[^}]*Not Responding: [A-Za-z0-9._]*" | head -1)
  case "$f" in
    *"Not Responding: "*)
      p=${f##*Not Responding: }
      case "$p" in
        org.kysecurity.*) return 0 ;;
      esac
      printf "%s REPAIRING: %s is not responding and holds focus, stopping it\n" "$(date -u +%H:%M:%S)" "$p"
      adb shell am force-stop "$p" > /dev/null 2>&1
      still=$(adb shell dumpsys window displays 2>/dev/null | grep -o "mCurrentFocus=Window{[^}]*Not Responding: [A-Za-z0-9._]*" | head -1)
      case "$still" in
        *"Not Responding: $p")
          xml=$(adb shell 'uiautomator dump /data/local/tmp/anr.xml >/dev/null 2>&1 && cat /data/local/tmp/anr.xml && rm -f /data/local/tmp/anr.xml' 2>/dev/null || true)
          bounds=$(printf '%s\n' "$xml" | sed 's/<node /\n<node /g' | awk '
            /resource-id="android:id\/aerr_wait"/ { if (match($0, /bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"/)) { wait = substr($0, RSTART + 8, RLENGTH - 9) } }
            /resource-id="android:id\/aerr_close"/ { if (match($0, /bounds="\[[0-9]+,[0-9]+\]\[[0-9]+,[0-9]+\]"/)) { closeb = substr($0, RSTART + 8, RLENGTH - 9) } }
            END { if (wait != "") print wait; else if (closeb != "") print closeb }
          ')
          if [ -n "$bounds" ]; then
            x=$(printf '%s\n' "$bounds" | tr -c '0-9' ' ' | awk '{print int(($1+$3)/2)}')
            y=$(printf '%s\n' "$bounds" | tr -c '0-9' ' ' | awk '{print int(($2+$4)/2)}')
            printf "%s REPAIRING: %s is persistent, tapping ANR button at %s %s\n" "$(date -u +%H:%M:%S)" "$p" "$x" "$y"
            adb shell input tap "$x" "$y" > /dev/null 2>&1
          else
            printf "%s REPAIRING: %s is persistent, sending DPAD_DOWN + ENTER to dismiss ANR\n" "$(date -u +%H:%M:%S)" "$p"
            adb shell input keyevent 20 > /dev/null 2>&1
            adb shell input keyevent 66 > /dev/null 2>&1
          fi ;;
      esac ;;
  esac
}

unlock() {
  adb push "$(dirname "$0")/keyguard-pin-device.sh" /data/local/tmp/keyguard-pin-device.sh > /dev/null || return 1
  # Nothing else enters the PIN yet, so a lock left by an earlier run is safe to clear here.
  adb shell rm -rf /data/local/tmp/keyguard-pin.lock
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
    dismiss_anr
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
# The same poll dismisses another app's "Application Not Responding" dialog: its window holds focus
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
    dismiss_anr
    sleep 10
  done
}

case "${1:-}" in
  unlock) unlock ;;
  watch) watch ;;
  *) echo "usage: $0 unlock|watch" >&2; exit 2 ;;
esac
