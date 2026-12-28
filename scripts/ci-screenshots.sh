#!/usr/bin/env bash
# Capture per-brand screen gallery (phone/tablet, light/dark) on a running CI emulator using a
# dedicated -PallowScreenshots=true debug APK + opt-in StoreScreenshotTest instrumentation pass.
# Never run this before unit or instrumentation tests, which assert ALLOW_SCREENSHOTS=false.
# Ends with 3 on a failed StoreScreenshotTest or a missing picture; ci-repeat.sh never repeats that.
# Usage: bash scripts/ci-screenshots.sh <KrotriPlay|KrotriGithub|KrotriFdroid|KyFdroid> [output-dir]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/ci-adb.sh
. "$ROOT/scripts/ci-adb.sh"
flavor=${1:-KrotriPlay}
case $flavor in
    KrotriPlay)
        brand=krotri
        brand_file="$ROOT/brand/brand-build-krotri.json"
        pkg="org.kysecurity.mail"
        apk_dir=krotriPlay
        apk_slug=krotri-play
        ;;
    KrotriGithub)
        brand=krotri
        brand_file="$ROOT/brand/brand-build-krotri.json"
        pkg="org.kysecurity.mail.github"
        apk_dir=krotriGithub
        apk_slug=krotri-github
        ;;
    KrotriFdroid)
        brand=krotri
        brand_file="$ROOT/brand/brand-build-krotri.json"
        pkg="org.kysecurity.mail.krotri.fdroid"
        apk_dir=krotriFdroid
        apk_slug=krotri-fdroid
        ;;
    KyFdroid)
        brand=ky
        brand_file="$ROOT/brand/brand-build.json"
        pkg="org.kysecurity.mail.fdroid"
        apk_dir=kyFdroid
        apk_slug=ky-fdroid
        ;;
    *) echo "Flavor must be KrotriPlay, KrotriGithub, KrotriFdroid, or KyFdroid." >&2; exit 1 ;;
esac
out=${2:-"$ROOT/build/screenshots/$apk_dir"}
rm -rf "$out"
mkdir -p "$out"

app_brand=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["products"]["kypost"]["native"]["name"])' "$brand_file")

gradle_args=(":app:assemble${flavor}Debug" ":app:assemble${flavor}DebugAndroidTest" -PallowScreenshots=true)
if [ -n "${KYPOST_CI_GRADLE_JVMARGS:-}" ]; then
    gradle_args=("-Dorg.gradle.jvmargs=${KYPOST_CI_GRADLE_JVMARGS}" "${gradle_args[@]}")
fi
"$ROOT/gradlew" "${gradle_args[@]}"
app_apk="$ROOT/app/build/outputs/apk/${apk_dir}/debug/app-${apk_slug}-debug.apk"
test_apk="$ROOT/app/build/outputs/apk/androidTest/${apk_dir}/debug/app-${apk_slug}-debug-androidTest.apk"
[ -f "$app_apk" ] || { echo "Screenshot APK not found: $app_apk" >&2; exit 1; }
[ -f "$test_apk" ] || { echo "Screenshot androidTest APK not found: $test_apk" >&2; exit 1; }

cleanup() {
    adb shell wm size reset >/dev/null 2>&1 || true
    adb shell wm density reset >/dev/null 2>&1 || true
    adb shell cmd uimode night no >/dev/null 2>&1 || true
    adb shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null 2>&1 || true
    adb shell pm clear "$pkg" >/dev/null 2>&1 || true
}
trap cleanup EXIT

screens=(
    01-signin
    02-signon
    03-inbox
    04-detail
    05-compose
    06-contacts
    07-folders
    08-scheduled
    09-settings
    10-themes
    11-about
)

run_capture_profile() {
    local form=$1
    local night=$2
    local profile="${form}-${night}"
    if [ "$form" = "tablet" ]; then
        adb shell wm size 2560x1600
        adb shell wm density 320
    else
        # Play takes phone pictures of 1080x1920, but none that is more than twice as tall as wide.
        adb shell wm size 1080x1920
        adb shell wm density 420
    fi
    if [ "$night" = "dark" ]; then
        adb shell cmd uimode night yes
    else
        adb shell cmd uimode night no
    fi
    sleep 1

    local result
    result=$(ADB_LIMIT=180 adb shell am instrument -w \
        -e class org.kysecurity.mail.StoreScreenshotTest \
        -e captureStoreScreenshots true \
        -e screenshotProfile "$profile" \
        "${pkg}.test/org.kysecurity.mail.KyPostTestRunner")
    printf '%s\n' "$result"
    if ! printf '%s\n' "$result" | grep -Eq 'OK \(1 test\)'; then
        echo "StoreScreenshotTest failed for profile=$profile" >&2
        exit 3
    fi

    mkdir -p "$out/$profile"
    ADB_LIMIT=120 adb pull "/sdcard/Android/data/${pkg}/files/screenshots/${profile}/." "$out/${profile}/" >/dev/null
    for name in "${screens[@]}"; do
        [ -s "$out/${profile}/${name}.png" ] || { echo "Missing or empty screenshot: $out/${profile}/${name}.png" >&2; exit 3; }
    done
}

adb shell settings put global sysui_demo_allowed 1
for cmd in "enter" "clock -e hhmm 1200" "notifications -e visible false" \
    "battery -e level 100 -e plugged false" "network -e wifi show -e level 4 -e mobile hide"; do
    # shellcheck disable=SC2086 # command plus its extras
    adb shell am broadcast -a com.android.systemui.demo -e command $cmd >/dev/null
done

ADB_LIMIT=120 adb install -r "$app_apk" >/dev/null
ADB_LIMIT=120 adb install -r "$test_apk" >/dev/null
adb shell pm clear "$pkg" >/dev/null
adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true

profiles=(phone-light phone-dark tablet-light tablet-dark)
for p in "${profiles[@]}"; do
    run_capture_profile "${p%-*}" "${p#*-}"
done

python3 -I - "$out" "$app_brand" "${profiles[@]}" <<'PY'
import html, os, sys

out_dir = sys.argv[1]
app_brand = sys.argv[2]
profiles = sys.argv[3:]
screens = [
    ("01-signin", "Sign-in & legal footer"),
    ("02-signon", "Account sign-on"),
    ("03-inbox", "Inbox (Try demo)"),
    ("04-detail", "Message reader"),
    ("05-compose", "Compose"),
    ("06-contacts", "Contacts"),
    ("07-folders", "Folders"),
    ("08-scheduled", "Scheduled sends"),
    ("09-settings", "Settings"),
    ("10-themes", "Themes"),
    ("11-about", "About"),
]

rows_html = []
md_lines = [
    f"### {app_brand} screen gallery",
    "",
    "| Screen | " + " | ".join(profiles) + " |",
    "| --- | " + " | ".join(["---"] * len(profiles)) + " |",
]

for slug, label in screens:
    cells = []
    md_cells = []
    for prof in profiles:
        rel = f"{prof}/{slug}.png"
        full = os.path.join(out_dir, rel)
        if not os.path.isfile(full) or os.path.getsize(full) == 0:
            raise SystemExit(f"Missing screenshot: {full}")
        cells.append(
            f'<td><a href="{html.escape(rel)}"><img src="{html.escape(rel)}" alt="{html.escape(label)} ({html.escape(prof)})" loading="lazy"></a></td>'
        )
        md_cells.append(f"`{rel}`")
    rows_html.append(f"<tr><th>{html.escape(label)}</th>" + "".join(cells) + "</tr>")
    md_lines.append(f"| {label} | " + " | ".join(md_cells) + " |")

header_cells = "".join(f"<th>{html.escape(p)}</th>" for p in profiles)
page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(app_brand)} Screen Gallery</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 24px; background: #141418; color: #f4f4f6; }}
  h1 {{ font-size: 22px; margin-bottom: 16px; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ border: 1px solid #2e2e38; padding: 10px; vertical-align: top; text-align: left; }}
  th {{ background: #1e1e26; }}
  img {{ max-width: 280px; max-height: 460px; height: auto; display: block; border-radius: 8px; }}
</style>
</head>
<body>
<h1>{html.escape(app_brand)} Screen Gallery</h1>
<table>
<thead><tr><th>Screen</th>{header_cells}</tr></thead>
<tbody>
{"".join(rows_html)}
</tbody>
</table>
</body>
</html>
"""

with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
    f.write(page)
with open(os.path.join(out_dir, "gallery-summary.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(md_lines) + "\n")
PY

find "$out" -maxdepth 2 \( -name '*.png' -o -name 'index.html' \) | sort
