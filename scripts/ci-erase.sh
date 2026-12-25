#!/usr/bin/env bash
# The erase after the server removed this phone, for real: Android resets the app, which ends the process, so no test
# inside it can watch. For each step the process is ended there; the next start of the app has to finish the erase.
# Needs a device without a keyguard. Usage: bash scripts/ci-erase.sh <KrotriPlay|KyFdroid>
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
# shellcheck source=scripts/ci-adb.sh
. scripts/ci-adb.sh
case $1 in
  KrotriPlay) pkg=org.kysecurity.mail apk=krotriPlay/debug/app-krotri-play-debug ;;
  KyFdroid) pkg=org.kysecurity.mail.fdroid apk=kyFdroid/debug/app-ky-fdroid-debug ;;
  *) echo "unknown flavor $1" >&2; exit 1 ;;
esac
out=app/build/outputs/apk
ADB_LIMIT=120 adb install -r "$out/$apk.apk" && ADB_LIMIT=120 adb install -r "$out/androidTest/$apk-androidTest.apk" || exit 1

run() { # step, test
  ADB_LIMIT=150 adb shell am instrument -w -e eraseStopsAt "$1" -e class "org.kysecurity.mail.push.EraseFromOutsideTest#$2" \
    "$pkg.test/org.kysecurity.mail.KyPostTestRunner" | tr -d '\r'
}
files() { adb shell "run-as $pkg find . -type f" | tr -d '\r'; }
# Its mark is on the disk until the erase is through.
owed() { [[ $(adb shell "run-as $pkg cat shared_prefs/org.kysecurity.mail.wipe_state.xml 2>/dev/null") == *wipe_in_progress* ]]; }

failed=0
for step in outside key network reset screen refused; do
  echo "== the erase, stopped at: $step"
  adb shell pm clear "$pkg" > /dev/null
  since=$(adb shell date "'+%m-%d %H:%M:%S.000'" | tr -d '\r')
  problem=
  text=$(run "$step" erase)
  case $text in *'Process crashed'*) ;; *) problem="the process did not end: $text" ;; esac
  case $step in
    screen|refused) ;;
    *)
      [ -n "$problem" ] || owed || problem="stopped, and no erase is owed"
      adb shell am start -W -n "$pkg/org.kysecurity.mail.MainActivity" > /dev/null
      ;;
  esac
  for _ in $(seq 30); do owed || break; sleep 1; done
  sleep 1
  if [ -z "$problem" ] && owed; then problem="the erase is still owed"; fi
  rest=$(files)
  case $rest in *every-step*|*kypost_mail.db*|*db_key_secure*) problem="$problem left: $rest" ;; esac
  # The app itself can't see one any more after the reset.
  if adb shell ls /sdcard/Download | grep kypost-every-step; then problem="$problem a saved attachment is left"; fi
  # Android deletes every file; by hand a few plain settings stay.
  if [ "$step" != refused ]; then echo "files: $(printf '%s' "$rest" | grep -c .)"; fi
  if [ -z "$problem" ]; then
    text=$(run "$step" look)
    case $text in *'OK (1 test)'*) ;; *) problem=$text ;; esac
  fi
  if [ -n "$problem" ]; then
    failed=1
    echo "FAILED: $problem"
    adb logcat -d -T "$since" | grep -E 'SecurityWipe|AndroidRuntime|TestRunner|clearApplicationUserData|clear data' | tail -40
  else
    echo "ok"
  fi
done
adb shell pm clear "$pkg" > /dev/null
exit $failed
