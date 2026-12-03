#!/usr/bin/env bash
# Capture per-brand store-preview screenshots on a running CI emulator using a dedicated
# -PallowScreenshots=true debug APK + opt-in StoreScreenshotTest instrumentation pass.
# Never run this before unit or instrumentation tests, which assert ALLOW_SCREENSHOTS=false.
# Usage: bash scripts/ci-screenshots.sh <Play|Github|Fdroid> [output-dir]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
flavor=${1:-Play}
case $flavor in
    Play)
        brand=krotri
        pkg="org.kysecurity.mail"
        ;;
    Github)
        brand=ky
        pkg="org.kysecurity.mail.github"
        ;;
    Fdroid)
        brand=ky
        pkg="org.kysecurity.mail.fdroid"
        ;;
    *) echo "Flavor must be Play, Github or Fdroid." >&2; exit 1 ;;
esac
out=${2:-"$ROOT/build/screenshots/$brand"}
mkdir -p "$out"

"$ROOT/gradlew" --no-daemon ":app:assemble${flavor}Debug" ":app:assemble${flavor}DebugAndroidTest" -PallowScreenshots=true
app_apk="$ROOT/app/build/outputs/apk/${flavor,,}/debug/app-${flavor,,}-debug.apk"
test_apk="$ROOT/app/build/outputs/apk/androidTest/${flavor,,}/debug/app-${flavor,,}-debug-androidTest.apk"
[ -f "$app_apk" ] || { echo "Screenshot APK not found: $app_apk" >&2; exit 1; }
[ -f "$test_apk" ] || { echo "Screenshot androidTest APK not found: $test_apk" >&2; exit 1; }

cleanup() {
    adb shell cmd uimode night no >/dev/null 2>&1 || true
    adb shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null 2>&1 || true
    adb shell pm clear "$pkg" >/dev/null 2>&1 || true
}
trap cleanup EXIT

run_capture_pass() {
    local mode=$1
    local result
    result=$(adb shell am instrument -w \
        -e class org.kysecurity.mail.StoreScreenshotTest \
        -e captureStoreScreenshots true \
        -e screenshotMode "$mode" \
        "${pkg}.test/androidx.test.runner.AndroidJUnitRunner")
    printf '%s\n' "$result"
    if ! printf '%s\n' "$result" | grep -Eq 'OK \(1 test\)'; then
        echo "StoreScreenshotTest failed for mode=$mode" >&2
        exit 1
    fi
}

adb shell settings put global sysui_demo_allowed 1
for cmd in "enter" "clock -e hhmm 1200" "notifications -e visible false" \
    "battery -e level 100 -e plugged false" "network -e wifi show -e level 4 -e mobile hide"; do
    # shellcheck disable=SC2086 # command plus its extras
    adb shell am broadcast -a com.android.systemui.demo -e command $cmd >/dev/null
done

adb install -r "$app_apk" >/dev/null
adb install -r "$test_apk" >/dev/null
adb shell pm clear "$pkg" >/dev/null
adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true

# Light mode screenshots (Heather Light on Play, Busnes Light on F-Droid/GitHub)
adb shell cmd uimode night no
run_capture_pass light

# Dark mode screenshots (Heather Dark on Play, Busnes Dark on F-Droid/GitHub)
adb shell cmd uimode night yes
run_capture_pass dark

for name in 01-pairing-light 02-themes-light 03-signon-light 04-about-light 05-pairing-dark 06-themes-dark; do
    adb pull "/sdcard/Android/data/${pkg}/files/screenshots/${name}.png" "$out/${name}.png" >/dev/null
    [ -s "$out/${name}.png" ] || { echo "Missing or empty screenshot: $out/${name}.png" >&2; exit 1; }
done

ls -1 "$out"
