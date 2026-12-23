#!/usr/bin/env python3
"""Decides whether a failed device step may run once more; used by ci-repeat.sh.

Exit 0 and the reason: the emulator was at fault. Exit 1 and why not: everything else, and
everything that is unclear. A failing test or a crash of the app is never repeated.
"""
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

APP = r"org\.kysecurity\.mail[\w.]*"
PLAY_SERVICES = re.compile(rf"Killing \d+:{APP}/\S+ \(adj [-\d]+\): depends on provider com\.google\.android\.gms")
LOST = re.compile(r" adbd +: \S+: connection terminated")
TEST = re.compile(r" TestRunner: (run started|run finished|started|finished|failed): (.*)")
CRASH = re.compile(
    rf"AndroidRuntime: Process: {APP}|ANR in {APP}|Process {APP} \(pid \d+\) has died|Fatal signal .*security\.mail"
    rf"|>>> {APP}|Crash of app {APP}|Killing \d+:{APP}/"
)
# Somebody stopped the app on purpose. ci-screenshots.sh does; nothing does during a test run.
STOPPED = re.compile(rf"Killing \d+:{APP}/\S+ \(adj [-\d]+\): stop {APP} due to|Crash of app {APP} running instrumentation")


class No(Exception):
    """Why the step is not repeated."""


def failed_tests(results):
    files = list(pathlib.Path(results).rglob("TEST-*.xml"))
    if not files:
        raise No("there is no result file, so it is unclear whether a test failed")
    try:
        cases = [case for file in files for case in ET.parse(file).iter("testcase")]
    except ET.ParseError as error:
        raise No(f"the result file cannot be read ({error})") from error
    return {
        f"{case.get('name')}({case.get('classname')})"
        for case in cases if case.find("failure") is not None or case.find("error") is not None
    }


def decide(step, mark, log, results, evidence=""):
    lines = log.splitlines()
    start = next((i for i, line in enumerate(lines) if " CiRepeat" in line and line.rstrip().endswith(mark)), None)
    if start is None:
        raise No("the device log does not reach back to the start of the step")
    lines = lines[start:]
    if step == "gate" and any(PLAY_SERVICES.search(line) for line in lines):
        return "Play services restarted and took the app with it (#364)"

    lost_at = next((i for i, line in enumerate(lines) if LOST.search(line)), None)
    if lost_at is None and not evidence:
        raise No("the emulator stayed connected")
    reason = evidence if lost_at is None else "the device log shows the lost adb connection: " + lines[lost_at].strip()

    screenshots = step == "screenshots"
    running, in_run = None, False
    for i, line in enumerate(lines):
        crash = CRASH.search(line)
        if crash and (in_run or screenshots) and not (screenshots and STOPPED.search(line)):
            raise No("the app crashed or was killed: " + line.strip())
        event = TEST.search(line)
        if not event:
            continue
        what, name = event.groups()
        # What the lost connection itself broke comes after it; the result file has the last word.
        if lost_at is not None and i > lost_at and what != "run finished":
            continue
        if what == "failed":
            raise No("a test had already failed: " + name)
        if what == "run started":
            in_run = True
        elif what == "run finished":
            if not screenshots:
                raise No("the test run was complete")
        elif what == "started":
            running = name
        elif what == "finished":
            running = None
    if screenshots:
        return reason
    if not in_run:
        raise No("the connection was not lost during a test run")
    others = failed_tests(results) - {running, "testRunFailed(android-test)"}
    if others:
        raise No("a test failed: " + ", ".join(sorted(others)))
    return reason


def main(step, mark, log, results, evidence):
    try:
        text = pathlib.Path(log).read_text(encoding="utf-8", errors="replace")
        print(decide(step, mark, text, results, evidence))
        return 0
    except No as why:
        print(why)
    except OSError as error:
        print(f"the device log cannot be read ({error})")
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
