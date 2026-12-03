#!/usr/bin/env bash
# Capture per-brand store-preview screenshots on a running CI emulator using a dedicated
# -PallowScreenshots=true debug APK. Never run this before unit or instrumentation tests,
# which assert ALLOW_SCREENSHOTS=false.
# Usage: bash scripts/ci-screenshots.sh <Play|Github|Fdroid> [output-dir]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
flavor=${1:-Play}
case $flavor in
    Play)
        brand=krotri
        pkg="org.kysecurity.mail"
        brand_file="$ROOT/brand/brand-build-krotri.json"
        ;;
    Github)
        brand=ky
        pkg="org.kysecurity.mail.github"
        brand_file="$ROOT/brand/brand-build.json"
        ;;
    Fdroid)
        brand=ky
        pkg="org.kysecurity.mail.fdroid"
        brand_file="$ROOT/brand/brand-build.json"
        ;;
    *) echo "Flavor must be Play, Github or Fdroid." >&2; exit 1 ;;
esac
out=${2:-"$ROOT/build/screenshots/$brand"}
mkdir -p "$out"

operator_line=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["strings"]["operatorLine"])' "$brand_file")

"$ROOT/gradlew" --no-daemon ":app:assemble${flavor}Debug" -PallowScreenshots=true
apk="$ROOT/app/build/outputs/apk/${flavor,,}/debug/app-${flavor,,}-debug.apk"
[ -f "$apk" ] || { echo "Screenshot APK not found: $apk" >&2; exit 1; }

cleanup() {
    adb shell cmd uimode night no >/dev/null 2>&1 || true
    adb shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null 2>&1 || true
    adb shell pm clear "$pkg" >/dev/null 2>&1 || true
}
trap cleanup EXIT

dump_xml() {
    adb shell uiautomator dump /sdcard/window_dump.xml >/dev/null 2>&1 || true
    adb exec-out cat /sdcard/window_dump.xml 2>/dev/null || true
}

wait_for_text() {
    local needle=$1
    local attempts=${2:-25}
    for _ in $(seq "$attempts"); do
        if dump_xml | grep -Fq "$needle"; then
            return 0
        fi
        sleep 1
    done
    echo "Timed out waiting for text: $needle" >&2
    return 1
}

tap_text() {
    local needle=$1
    local coords=""
    for _ in $(seq 20); do
        coords=$(dump_xml | python3 -I -c '
import re, sys, xml.etree.ElementTree as ET
needle = sys.argv[1]
raw = sys.stdin.read()
start = raw.find("<?xml")
if start == -1:
    sys.exit(0)
try:
    root = ET.fromstring(raw[start:])
except ET.ParseError:
    sys.exit(0)
for node in root.iter("node"):
    text = node.attrib.get("text", "")
    desc = node.attrib.get("content-desc", "")
    if needle in text or needle in desc:
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.attrib.get("bounds", ""))
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            print((x1 + x2) // 2, (y1 + y2) // 2)
            sys.exit(0)
' "$needle")
        if [ -n "$coords" ]; then
            # shellcheck disable=SC2086 # two integers
            adb shell input tap $coords
            return 0
        fi
        sleep 1
    done
    echo "Could not find UI node matching: $needle" >&2
    return 1
}

capture() {
    local name=$1
    local needle=$2
    wait_for_text "$needle" 30
    sleep 1
    adb exec-out screencap -p > "$out/$name.png"
    [ -s "$out/$name.png" ] || { echo "Empty screenshot: $out/$name.png" >&2; exit 1; }
}

adb shell settings put global sysui_demo_allowed 1
for cmd in "enter" "clock -e hhmm 1200" "notifications -e visible false" \
    "battery -e level 100 -e plugged false" "network -e wifi show -e level 4 -e mobile hide"; do
    # shellcheck disable=SC2086 # command plus its extras
    adb shell am broadcast -a com.android.systemui.demo -e command $cmd >/dev/null
done

adb install -r "$apk" >/dev/null

# Light mode screenshots (Heather Light on Play, Busnes Light on F-Droid/GitHub)
adb shell cmd uimode night no
adb shell pm clear "$pkg" >/dev/null
adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
adb shell am start -W -n "$pkg/org.kysecurity.mail.MainActivity" >/dev/null
capture "01-launch-light" "Scan QR"

adb shell am start -W -n "$pkg/org.kysecurity.mail.ThemesActivity" >/dev/null
if [ "$brand" = "krotri" ]; then
    capture "02-themes-light" "Heather"
else
    capture "02-themes-light" "Busnes"
fi

adb shell am start -W -n "$pkg/org.kysecurity.mail.signon.KyIdentitySignOnActivity" >/dev/null
capture "03-signon-light" "$operator_line"

adb shell am start -W -n "$pkg/org.kysecurity.mail.SettingsActivity" >/dev/null
wait_for_text "About" 25
if ! dump_xml | grep -Fq "Version and license"; then
    adb shell input swipe 500 1800 500 400 250
    sleep 1
fi
tap_text "About"
capture "04-about-light" "$operator_line"

# Dark mode screenshots (Heather Dark on Play, Busnes Dark on F-Droid/GitHub)
adb shell cmd uimode night yes
adb shell am start -W -n "$pkg/org.kysecurity.mail.ThemesActivity" >/dev/null
if [ "$brand" = "krotri" ]; then
    capture "05-themes-dark" "Heather"
else
    capture "05-themes-dark" "Busnes"
fi

ls -1 "$out"
