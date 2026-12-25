import io
import tempfile
import subprocess
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
import check_host as host


class HostChecks(unittest.TestCase):
    def setUp(self):
        self.data = dict(preflight=True, errors=[], clean=True, joined=True, observations=2,
                         before={"a":1}, after={"a":1},
                         results={k:dict(valid=True, timeout=False, code=0) for k in host.STEPS})
        self.records = []
        for step in host.STEPS:
            self.records += [dict(event="dispatch",step=step), dict(event="completed",step=step,code=0)]
        self.records.append(dict(event="stop",reason="closed",inflight=[]))

    def native(self):
        self.now = 0
        return host.HostGuard(io.StringIO(), lambda: self.now, output_drive="d")

    @patch.object(host, "low_memory", return_value=False)
    def test_native_preflight_and_runtime_without_guest_reserve(self, low):
        guard = self.native()
        for self.now in (0, 30):
            guard.sample(7.27, 18, 12, 10, 32, 2, 42)
        self.assertTrue(guard.check())
        guard.supplement(2.9, {"c": 18, "d": 12}, {"cpu": 2, "c": 5, "d": 8, "disk0": 11})
        self.assertTrue(guard.check())
        low.return_value = True
        guard.supplement(2.9, {"c": 18, "d": 12}, {"cpu": 2, "c": 5, "d": 8, "disk0": 11})
        self.assertEqual(guard.reason, "capacity")

    @patch.object(host, "low_memory", return_value=False)
    def test_native_output_capacity(self, low):
        guard = self.native()
        guard.sample(9, 80, .49, 3, 2, 5, 5)
        self.assertEqual(guard.reason, "memory_or_capacity")

    @patch.object(host.subprocess, "run")
    def test_native_snapshot(self, run):
        state = dict.fromkeys(host.HOST_FIELDS, 0)
        state["elevated"] = False
        self.assertFalse({"vm", "parentMatches"}.intersection(state))
        run.return_value = subprocess.CompletedProcess([], 0, host.json.dumps(state), "")
        self.assertEqual(host.snapshot({}), state)
        for change in ({"elevated": True}, {"processes": 1}):
            run.return_value.stdout = host.json.dumps({**state, **change})
            with self.assertRaisesRegex(RuntimeError, "host_not_ready"):
                host.snapshot({})

    def test_valid(self):
        self.assertTrue(host.passed(self.data,self.records))

    def test_monitor_roots_survive_cleanup(self):
        from lab_guard import resolve_roots
        with tempfile.TemporaryDirectory() as scratch:
            run=Path(scratch).resolve()
            temp=run/"_tmp"
            temp.mkdir()
            paths=host.monitor_paths(run,temp)
            roots=resolve_roots(paths)
            self.assertIn(run, paths)
            self.assertNotIn(temp, paths)
            self.assertTrue(host.cleanup(temp,run,host.LabGuard(io.StringIO()),host.identity(temp)))
            self.assertEqual(roots,resolve_roots(paths))

    def test_replaced_directory(self):
        with tempfile.TemporaryDirectory() as scratch:
            run=Path(scratch).resolve()
            temp=run/"_tmp"
            temp.mkdir()
            expected=host.identity(temp)
            temp.rename(run/"old")
            temp.mkdir()
            (temp/"sentinel").write_text("keep")
            with self.assertRaises(RuntimeError):host.cleanup(temp,run,host.LabGuard(io.StringIO()),expected)
            self.assertEqual((temp/"sentinel").read_text(),"keep")

    def test_runtime_environment(self):
        for seed in ({}, {k:"路径 test" for k in host.KEYS}):
            copy, flags=host.child_environment(Path("private"),seed)
            for k in host.KEYS:
                self.assertEqual(k in copy,k in seed)
                self.assertEqual(copy.get(k),seed.get(k))
                self.assertTrue(flags[k]["inherited"])

    def test_missing_step(self):
        for k in host.STEPS:
            with self.subTest(k=k):
                self.assertFalse(host.passed(self.data,[v for v in self.records if v.get("step")!=k]))

    def test_late_alarm(self):
        self.records[-1]["reason"]="two_windows_disk0"
        self.assertFalse(host.passed(self.data,self.records))

    def test_after_stop(self):
        self.records.insert(0,self.records.pop())
        self.assertFalse(host.passed(self.data,self.records))

    def test_nonzero(self):
        self.records[1]["code"]=1
        self.assertFalse(host.passed(self.data,self.records))

    def test_rollback_and_monitor(self):
        for change in [dict(clean=False),dict(observations=0),dict(joined=False),dict(after={"a":2}),
                       dict(errors=["failure"]),dict(preflight=False)]:
            with self.subTest(change=change):
                self.assertFalse(host.passed({**self.data,**change},self.records))

    def test_timeout(self):
        self.data["results"]["offscreen"]["timeout"]=True
        self.assertFalse(host.passed(self.data,self.records))

    def test_bad_result(self):
        self.data["results"]["cli_check"]["valid"]=False
        self.assertFalse(host.passed(self.data,self.records))

    def test_dispatch_latch(self):
        guard=host.LabGuard(io.StringIO(),lambda:now)
        for now in (0,30,60,90,120):
            guard.sample(10,55,45,5,4,9,93 if now in (60,90) else 10)
        launcher=Mock()
        self.assertEqual(guard.reason,"two_windows_disk0")
        with self.assertRaises(RuntimeError):
            guard.dispatch("blocked",[],launcher)
        launcher.assert_not_called()
        print("stop=two_windows_disk0 blocked=1 dispatches_after_stop=0")


if __name__=="__main__":
    unittest.main(verbosity=2)
