#!/system/bin/sh
# Runs ON the CI emulator: ci-keyguard.sh pushes it to /data/local/tmp. Usage: sh <this> <pin>
# Enters the PIN once, and only while the keyguard is up. Two callers share the device: the
# ci-keyguard.sh watcher and the KeyguardGuard test listener. Two interleaved entries corrupt
# each other's digits or type into the test Activity, so a lock directory lets one in at a time.
L=/data/local/tmp/keyguard-pin.lock
if ! mkdir "$L" 2> /dev/null; then
  # Held. Older than 30 s means its holder died mid-entry (one entry takes ~4 s); take it over.
  [ $(($(date +%s) - $(stat -c %Y "$L"))) -gt 30 ] || exit 0
  touch "$L"
fi
trap 'rmdir "$L"' EXIT
# Re-check under the lock: the other caller may have just unlocked it.
dumpsys activity activities | grep -q "mKeyguardShowing=true" || exit 0
input keyevent 224
wm dismiss-keyguard
# Swipe up the middle of the REAL display to raise the bouncer. The CI AVD is 320x640, so the
# fixed `input swipe 540 1600 540 400` this replaced landed off screen: run 47117393060's watcher
# made 219 repairs in 37 minutes and none took.
size=$(wm size | tail -n 1 | sed 's/.*: //')
w=${size%x*}
h=${size#*x}
input swipe $((w / 2)) $((h * 4 / 5)) $((w / 2)) $((h / 5)) 300
sleep 1
# Clear digits an earlier attempt left, so they never make a wrong attempt.
input keyevent 67 67 67 67 67 67 67 67
input text "$1"
input keyevent 66
sleep 2
