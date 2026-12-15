#!/bin/sh
# Offline test for ci-gms-retry.sh with a fake adb and fake test commands.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
# Fake adb: `logcat -d` prints $tmp/next-logcat, everything else succeeds.
cat > "$tmp/bin/adb" <<FAKE
#!/bin/sh
[ "\$1 \$2" = "logcat -d" ] && cat "$tmp/next-logcat" 2>/dev/null
exit 0
FAKE
chmod +x "$tmp/bin/adb"
export PATH="$tmp/bin:$PATH" LOGCAT="$tmp/logcat.txt"
gms='12-14 21:48:27.252   520   535 I ActivityManager: Killing 6262:org.kysecurity.mail/u0a192 (adj 0): depends on provider com.google.android.gms/.fonts.provider.FontsProvider in dying proc com.google.android.gms.persistent (adj -10000)'
other='12-14 21:48:27.252   520   535 E AndroidRuntime: FATAL EXCEPTION: main'
fail=0
check() { # name expected-exit expected-runs logcat-line runs-that-fail
  name=$1 want=$2 runs=$3
  printf '%s\n' "$4" > "$tmp/next-logcat"
  echo 0 > "$tmp/count"
  cat > "$tmp/test-cmd" <<CMD
#!/bin/sh
n=\$((\$(cat "$tmp/count") + 1)); echo \$n > "$tmp/count"
[ \$n -le $5 ] && exit 1
exit 0
CMD
  chmod +x "$tmp/test-cmd"
  set +e; sh "$here/ci-gms-retry.sh" "$tmp/test-cmd" 2>/dev/null; got=$?; set -e
  if [ "$got" = "$want" ] && [ "$(cat "$tmp/count")" = "$runs" ]; then echo "ok   $name"
  else echo "FAIL $name: exit $got (want $want), runs $(cat "$tmp/count") (want $runs)"; fail=1; fi
}
check 'a pass runs once' 0 1 '' 0
check 'a Play services kill runs once more and passes' 0 2 "$gms" 1
check 'a Play services kill twice fails after two runs' 1 2 "$gms" 2
check 'any other failure fails at once' 1 1 "$other" 1
check 'a kill of another app is not retried' 1 1 "$(echo "$gms" | sed 's/org.kysecurity.mail/com.example.other/')" 1
exit $fail
