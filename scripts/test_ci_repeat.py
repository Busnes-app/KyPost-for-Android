"""ci-repeat.sh repeats a device step once after a fault of the emulator, never after a failure of the app.

The samples are from three real runs: #385 lost its adb connection for 0.7 s during the suite
(run 51330824423), #384's emulator froze (run 51314558260), and in #364 Play services took the app
down (run 49400372908). 385-logcat.txt keeps only the lines about adb, the test runner and the app, up
to the moment Gradle gave up. #364's device log is gone, except for the kill that the issue quotes.
"""
import importlib.util
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).parent
SAMPLES = HERE / "ci-repeat-samples"
spec = importlib.util.spec_from_file_location("ci_repeat_decision", HERE / "ci_repeat_decision.py")
decision = importlib.util.module_from_spec(spec)
spec.loader.exec_module(decision)

MARK = "suite-1"
START = f"12-23 12:25:20.000  4000  4000 I CiRepeat: {MARK}"
LOG_385 = (SAMPLES / "385-logcat.txt").read_text().splitlines()
LOST = next(i for i, line in enumerate(LOG_385) if "connection terminated" in line)
PLAY_SERVICES = (
    "12-14 21:48:27.252   520   535 I ActivityManager: Killing 6262:org.kysecurity.mail/u0a192 (adj 0): depends on provider"
    " com.google.android.gms/.fonts.provider.FontsProvider in dying proc com.google.android.gms.persistent (adj -10000)"
)
GATE = "org.kysecurity.mail.ui.ComposeDraftEditTest"
LOG_364 = [
    "12-14 21:48:25.000  6262  6300 I TestRunner: run started: 3 tests",
    f"12-14 21:48:25.100  6262  6300 I TestRunner: started: sendingTheEditDeletesTheOldDraft({GATE})",
    f"12-14 21:48:26.900  6262  6300 I TestRunner: finished: sendingTheEditDeletesTheOldDraft({GATE})",
    f"12-14 21:48:26.925  6262  6300 I TestRunner: started: aLateEmptyReportFromTheEditorStillSendsTheEdit({GATE})",
    PLAY_SERVICES,
    "12-14 21:48:27.260   520   535 W ActivityManager: Crash of app org.kysecurity.mail running instrumentation ComponentInfo{x}",
]
FAILED = "12-23 12:25:33.000  4565  4637 E TestRunner: failed: drafts(org.kysecurity.mail.DraftTest)"
CRASHES = (
    "12-23 12:25:33.000  4565  4565 E AndroidRuntime: Process: org.kysecurity.mail, PID: 4565",
    "12-23 12:25:33.000   624   700 E ActivityManager: ANR in org.kysecurity.mail (org.kysecurity.mail/.MainActivity)",
    "12-23 12:25:33.000  4565  4600 F libc    : Fatal signal 11 (SIGSEGV), code 1 in tid 4600 (x), pid 4565 (ysecurity.mail)",
    "12-23 12:25:33.000   624   700 I ActivityManager: Process org.kysecurity.mail (pid 4565) has died: fg  TOP",
    PLAY_SERVICES,
)


class DecisionTest(unittest.TestCase):
    def setUp(self):
        self.results = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.results)
        shutil.copy(SAMPLES / "385-results.xml", self.results / "TEST-385.xml")

    def decide(self, lines, step="suite", evidence=""):
        return decision.decide(step, MARK, "\n".join(lines), self.results, evidence)

    def assert_no(self, why, lines, **more):
        with self.assertRaises(decision.No) as no:
            self.decide(lines, **more)
        self.assertIn(why, str(no.exception))

    def without_loss(self):
        return [line for line in LOG_385 if " adbd " not in line]

    def test_385_lost_connection_is_repeated(self):
        self.assertIn("host-17: connection terminated", self.decide([START, *LOG_385]))

    def test_a_loss_that_only_adb_saw_is_repeated(self):
        self.assertEqual("adb connection 1 was replaced by 2", self.decide(
            [START, *self.without_loss()], evidence="adb connection 1 was replaced by 2"))

    def test_no_loss_is_not_repeated(self):
        self.assert_no("stayed connected", [START, *self.without_loss()])

    def test_a_failed_test_is_not_repeated(self):
        active = "12-23 12:25:34.900  4565  4637 E TestRunner: failed: signOnScreenNarrowAtTheLargestFont(org.kysecurity.mail.SignInFooterTest)"
        for failed in (FAILED, active):
            for at in (LOST, LOST + 1, len(LOG_385)):
                with self.subTest(failed, at=at):
                    self.assert_no("a test failed: ", [START, *LOG_385[:at], failed, *LOG_385[at:]])
        self.assert_no("a test failed: drafts", [START, *self.without_loss(), FAILED], evidence="lost")

    def test_a_failed_test_that_only_the_result_file_has_is_not_repeated(self):
        """Also when it is the test that ran when the connection was lost."""
        file = self.results / "TEST-385.xml"
        text = file.read_text()
        passed = 'name="shareKeepsCcAndBcc" classname="org.kysecurity.mail.ComposeIntentParserTest" time="0.003" />'
        cut_off = "<failure>Test failed with status -1</failure>"
        incomplete = "Test run failed to complete. Expected 574 tests, received 14"
        for old, new, name in (
            (passed, passed[:-2] + "><failure>expected</failure></testcase>", "shareKeepsCcAndBcc"),
            (passed, passed[:-2] + f">{cut_off}</testcase>", "shareKeepsCcAndBcc"),
            (cut_off, "<failure>java.lang.AssertionError: no footer</failure>", "signOnScreenNarrowAtTheLargestFont"),
            (cut_off, cut_off + "<failure>java.lang.AssertionError: no footer</failure>", "signOnScreenNarrowAtTheLargestFont"),
            (cut_off, "<error>Test failed with status -1 at x</error>", "signOnScreenNarrowAtTheLargestFont"),
            (cut_off, "<failure/>", "signOnScreenNarrowAtTheLargestFont"),
            (cut_off, "<failure>Test failed with status -2</failure>", "signOnScreenNarrowAtTheLargestFont"),
            (incomplete, "Test instrumentation process crashed", "testRunFailed"),
        ):
            with self.subTest(new):
                self.assertEqual(1, text.count(old))
                file.write_text(text.replace(old, new))
                self.assert_no("a test failed: " + name, [START, *LOG_385])

    def test_a_crash_of_the_app_is_not_repeated(self):
        for crash in CRASHES:
            for at in (LOST, len(LOG_385)):
                with self.subTest(crash, at=at):
                    self.assert_no("the app crashed", [START, *LOG_385[:at], crash, *LOG_385[at:]])

    def test_a_loss_before_or_after_the_test_run_is_not_repeated(self):
        started = next(i for i, line in enumerate(LOG_385) if "run started" in line)
        self.assert_no("not happen during a test run", [START, LOG_385[LOST], *LOG_385[started:LOST]])
        finished = "12-23 12:25:34.000  4565  4637 I TestRunner: run finished: 574 tests, 0 failed, 0 ignored"
        self.assert_no("complete", [START, *LOG_385[:LOST], finished, *LOG_385[LOST:]])

    def test_anything_unclear_is_not_repeated(self):
        self.assert_no("does not reach back", LOG_385)
        self.assert_no("does not reach back", [], evidence="lost")
        file = self.results / "TEST-385.xml"
        file.write_text(file.read_text()[:500])
        self.assert_no("cannot be read", [START, *LOG_385])
        file.unlink()
        self.assert_no("no result file", [START, *LOG_385])

    def test_384_frozen_emulator_is_not_repeated(self):
        shutil.copy(SAMPLES / "384-results.xml", self.results / "TEST-385.xml")
        self.assert_no("does not reach back", [], step="gate", evidence="lost")

    def test_364_play_services_kill_repeats_only_the_gate(self):
        shutil.copy(SAMPLES / "364-results.xml", self.results / "TEST-385.xml")
        self.assertIn("#364", self.decide([START, *LOG_364], step="gate"))
        self.assert_no("stayed connected", [START, *LOG_364])
        self.assert_no("stayed connected", [START, *(line.replace("org.kysecurity.mail", "com.example") for line in LOG_364)], step="gate")
        self.assert_no("stayed connected", [*LOG_364, START], step="gate")
        self.assert_no("not happen during a test run", [START, PLAY_SERVICES], step="gate")

    def test_a_play_services_kill_hides_no_failure(self):
        file = self.results / "TEST-385.xml"
        self.assert_no("a test failed: ", [START, *LOG_364], step="gate")  # #385's results: another run
        text = (SAMPLES / "364-results.xml").read_text()
        file.write_text(text)
        self.assert_no("a test failed: drafts", [START, *LOG_364[:4], FAILED, *LOG_364[4:]], step="gate")
        for crash in CRASHES[:3]:
            for at in (4, len(LOG_364)):
                with self.subTest(crash, at=at):
                    self.assert_no("the app crashed", [START, *LOG_364[:at], crash, *LOG_364[at:]], step="gate")
        self.assert_no("the app crashed", [START, *LOG_364[:4], CRASHES[3], *LOG_364[4:]], step="gate")
        for old, new in (
            ("<failure>Test failed with status -1</failure>", "<failure>java.lang.AssertionError: no draft</failure>"),
            ("<failure>Test failed with status -1</failure>", "<failure/>"),
            ("due to Process crashed.", "due to a bug"),
        ):
            with self.subTest(new):
                self.assertEqual(1, text.count(old))
                file.write_text(text.replace(old, new))
                self.assert_no("a test failed: ", [START, *LOG_364], step="gate")
        file.unlink()
        self.assert_no("no result file", [START, *LOG_364], step="gate")

    def test_screenshots(self):
        stopped = [
            "12-23 13:29:45.167   529  2501 I ActivityManager: Killing 16054:org.kysecurity.mail/u0a194 (adj 0): stop org.kysecurity.mail due to from pid 16135",
            "12-23 12:25:40.762   624  2563 W ActivityManager: Crash of app org.kysecurity.mail running instrumentation ComponentInfo{x}",
        ]
        finished = "12-23 13:30:27.822 16537 16578 I TestRunner: run finished: 1 tests, 0 failed, 0 ignored"
        self.assertIn("connection terminated", self.decide([START, *stopped, finished, LOG_385[LOST]], step="screenshots"))
        self.assert_no("a test failed", [START, FAILED, LOG_385[LOST]], step="screenshots")
        for crash in CRASHES:
            with self.subTest(crash):
                self.assert_no("the app crashed", [START, crash, LOG_385[LOST]], step="screenshots")


# One file per state: `device` (up, offline, frozen), `connection` (adb's number for it), `log` (what
# logcat has after the mark). `calls` lists every adb call.
ADB = r"""#!/bin/bash
echo "$*" >>"$S/calls"
state=$(cat "$S/device")
case "$1" in
    kill-server) exit 0 ;;
    start-server) [ ! -e "$S/adb-restart-helps" ] || echo up >"$S/device"; exit 0 ;;
esac
[ "$state" != frozen ] || exec sleep 60
[ "$state" = up ] || { echo "adb: device offline" >&2; exit 1; }
case "$*" in
    "devices -l") echo "emulator-5554          device product:x transport_id:$(cat "$S/connection")" ;;
    "shell getprop "*) echo 1 ;;
    "shell log -t CiRepeat "*) echo "12-23 12:25:20.000  1  1 I CiRepeat: ${*: -1}" >>"$S/marks" ;;
    "logcat -d") cat "$S/marks" "$S/log" 2>/dev/null ;;
    "shell pm list packages "*) printf 'package:org.kysecurity.mail\r\n' ;;
esac
exit 0
"""


class RepeatTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.put("bin/adb", ADB)
        self.put("bin/pkill", '#!/bin/sh\necho "$*" >>"$S/pkill"\n')
        self.set("device", "up")
        self.set("connection", "1")
        self.set("log", "\n".join(LOG_385))

    def put(self, name, text):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def set(self, name, text=""):
        (self.dir / name).write_text(text + "\n")

    def lines(self, name):
        path = self.dir / name
        return path.read_text().splitlines() if path.exists() else []

    def repeat(self, first, second="exit 0", step="suite", results="385"):
        """Runs [step] with a command that does [first], then [second], and leaves that run's result file."""
        self.put("step", f"""#!/bin/bash
echo "$*" >>"$S/runs"
results=app/build/outputs/androidTest-results/connected
mkdir -p $results && cp "{SAMPLES}/{results}-results.xml" $results/TEST-x.xml
if [ "$(wc -l <"$S/runs")" -eq 1 ]; then {first}
else {second}
fi
""")
        return self.call(step, self.dir / "step", "all", "tests")

    def call(self, *arguments):
        env = dict(
            os.environ, S=str(self.dir), PATH=f"{self.dir / 'bin'}:{os.environ['PATH']}", CI_REPEAT_TMP=str(self.dir),
            CI_REPEAT_WAIT="1", CI_REPEAT_PROBE="1", GITHUB_STEP_SUMMARY=str(self.dir / "summary"),
        )
        return subprocess.run(
            ["bash", HERE / "ci-repeat.sh", *arguments], cwd=self.dir, env=env, capture_output=True, text=True, timeout=100)

    def assert_result(self, result, code, runs, repeated):
        said = result.stdout + result.stderr
        self.assertEqual(code, result.returncode, said)
        self.assertEqual(["all tests"] * runs, self.lines("runs"), said)
        self.assertEqual(repeated, "::warning title=Device step repeated::" in result.stdout, said)
        self.assertEqual(repeated, "Device step repeated" in "".join(self.lines("summary")), said)

    def test_a_pass_runs_once(self):
        self.assert_result(self.repeat("exit 0"), 0, 1, False)

    def test_a_lost_connection_repeats_the_whole_step_and_keeps_the_first_logs(self):
        result = self.repeat("exit 1")
        self.assert_result(result, 0, 2, True)
        self.assertIn("connection terminated", result.stdout)
        self.assertIn("connection terminated", (self.dir / "first-run/logcat.txt").read_text())
        self.assertTrue((self.dir / "first-run/results/TEST-x.xml").exists())
        for reset in ("wm size reset", "settings put system font_scale 1.0", "cmd uimode night no", "pm clear org.kysecurity.mail"):
            self.assertIn("shell " + reset, self.lines("calls"))

    def test_a_new_connection_number_is_a_loss(self):
        self.set("log", "\n".join(line for line in LOG_385 if " adbd " not in line))
        self.assert_result(self.repeat('echo 2 >"$S/connection"; exit 1'), 0, 2, True)

    def test_an_offline_device_that_an_adb_restart_brings_back(self):
        self.set("adb-restart-helps")
        self.assert_result(self.repeat('echo offline >"$S/device"; exit 1'), 0, 2, True)

    def test_a_failing_test_is_final(self):
        self.set("log", "\n".join([*LOG_385[:LOST], FAILED, *LOG_385[LOST:]]))
        result = self.repeat("exit 7")
        self.assert_result(result, 7, 1, False)
        self.assertIn("a test failed", result.stderr)

    def test_a_second_loss_is_final(self):
        self.assert_result(self.repeat("exit 1", "exit 1"), 1, 2, True)

    def test_one_repeat_for_the_whole_leg(self):
        self.set("log", "\n".join(LOG_364))
        self.assert_result(self.repeat("exit 1", step="gate", results="364"), 0, 2, True)
        self.set("log", "\n".join(LOG_385))
        (self.dir / "runs").unlink()
        (self.dir / "summary").unlink()
        result = self.repeat("exit 1")
        self.assert_result(result, 1, 1, False)
        self.assertIn("has had its one repeat", result.stderr)

    def test_a_frozen_emulator_ends_the_leg_quickly(self):
        begin = time.monotonic()
        result = self.repeat('echo frozen >"$S/device"; exit 1', step="gate")
        self.assert_result(result, 1, 1, False)
        self.assertIn("::error title=Emulator gone::", result.stdout)
        # The next line of ci.yml ends the leg without waiting for the emulator again.
        self.assertEqual(1, self.call("alive").returncode)
        self.assertEqual(["-9 -f qemu-system"], self.lines("pkill"))
        self.assertLess(time.monotonic() - begin, 30)

    def test_alive(self):
        self.assertEqual(0, self.call("alive").returncode)

    def test_a_screenshot_error_is_final_and_a_lost_connection_is_not(self):
        self.assert_result(self.repeat("exit 3", step="screenshots"), 3, 1, False)
        (self.dir / "runs").unlink()
        self.set("log", LOG_385[LOST])
        self.assert_result(self.repeat("exit 1", step="screenshots"), 0, 2, True)
        # The results there are the test steps', not the screenshots'.
        self.assertTrue((self.dir / "app/build/outputs/androidTest-results/connected/TEST-x.xml").exists())


if __name__ == "__main__":
    unittest.main()
