#!/bin/sh
# Runs an instrumented-test command, and runs it once more only when Android killed the app
# because Play services died under it (#364): the compose screen's WebView holds the Play
# services FontsProvider, so a Play services restart on the emulator takes the app with it.
# Any other failure fails at once. Leaves the last run's logcat in $LOGCAT (default /tmp/logcat.txt).
set -u
logcat=${LOGCAT:-/tmp/logcat.txt}
killed='Killing [0-9]+:org\.kysecurity\.mail[a-z.]*/[^ ]+ \(adj [-0-9]+\): depends on provider com\.google\.android\.gms'

adb logcat -c
"$@" && exit 0
adb logcat -d > "$logcat" 2>/dev/null
grep -Eq "$killed" "$logcat" || exit 1
echo "Play services restarted and took the app with it (#364); running once more" >&2
adb logcat -c
"$@" && exit 0
adb logcat -d > "$logcat" 2>/dev/null
exit 1
