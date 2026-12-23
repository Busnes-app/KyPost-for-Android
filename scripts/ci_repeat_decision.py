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
# What follows once Play services took the app down. A fault of the app itself is never in here.
GONE = re.compile(rf"Process {APP} \(pid \d+\) has died|Crash of app {APP} running instrumentation|Killing \d+:{APP}/")
# What Gradle writes for a test that never reported a result, and for its run after a lost connection (#385)
# or a killed app (#364). A real failure has a stack trace.
CUT_OFF = re.compile(r"Test failed with status -1")
INCOMPLETE = re.compile(r"Test run failed to complete\. Expected \d+ tests, received \d+")
KILLED = re.compile(r"Test run failed to complete\. Instrumentation run failed due to Process crashed\.")


class No(Exception):
    """Why the step is not repeated."""


def check_results(results, running, incomplete):
    """Allows only what a cut-off run leaves: [running] without a result, and the run as incomplete."""
    files = list(pathlib.Path(results).rglob("TEST-*.xml"))
    if not files:
        raise No("there is no result file, so it is unclear whether a test failed")
    try:
        cases = [case for file in files for case in ET.parse(file).iter("testcase")]
    except ET.ParseError as error:
        raise No(f"the result file cannot be read ({error})") from error
    cut_off = {running: CUT_OFF, "testRunFailed(android-test)": incomplete}
    for case in cases:
        name = f"{case.get('name')}({case.get('classname')})"
        for problem in [*case.findall("failure"), *case.findall("error")]:
            text = " ".join([problem.get("message") or "", problem.text or ""]).strip()
            if name not in cut_off or not cut_off[name].fullmatch(text):
                raise No(f"a test failed: {name}: {text[:200]}")


def decide(step, mark, log, results, evidence=""):
    lines = log.splitlines()
    start = next((i for i, line in enumerate(lines) if " CiRepeat" in line and line.rstrip().endswith(mark)), None)
    if start is None:
        raise No("the device log does not reach back to the start of the step")
    lines = lines[start:]
    # Also after the fault: whether the fault made the test fail is not clear, so it counts.
    for line in lines:
        event = TEST.search(line)
        if event and event[1] == "failed":
            raise No("a test failed: " + event[2])

    def first(pattern):
        return next((i for i, line in enumerate(lines) if pattern.search(line)), None)

    # The fault: at which line, why the step may run again, and what the result file says about the run.
    killed = step == "gate" and first(PLAY_SERVICES) is not None
    if killed:
        at, incomplete = first(PLAY_SERVICES), KILLED
        reason = "Play services restarted and took the app with it (#364)"
    else:
        at, incomplete = first(LOST), INCOMPLETE
        if at is None and not evidence:
            raise No("the emulator stayed connected")
        reason = evidence if at is None else "the device log shows the lost adb connection: " + lines[at].strip()

    screenshots = step == "screenshots"
    running, in_run = None, False
    for i, line in enumerate(lines):
        if CRASH.search(line) and (in_run or screenshots):
            excused = screenshots and STOPPED.search(line) or killed and (i == at or i > at and GONE.search(line))
            if not excused:
                raise No("the app crashed or was killed: " + line.strip())
        event = TEST.search(line)
        if not event:
            continue
        what, name = event.groups()
        # The test that ran at the fault is the one that was cut off.
        if at is not None and i > at and what != "run finished":
            continue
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
        raise No("it did not happen during a test run")
    check_results(results, running, incomplete)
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
