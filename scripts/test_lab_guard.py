import io
import json
import unittest
from unittest.mock import Mock
from lab_guard import Guard


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.time = 0
        self.log = io.StringIO()
        self.guard = Guard(self.log, lambda: self.time)
        self.start = Mock(return_value=Mock())
        self.sample()
        self.sample()

    def sample(self, cpu=12, c=12, d=12, disk=17, free=9):
        self.time += 30
        self.guard.sample(free, 80, 100, cpu, c, d, disk)

    def blocked(self):
        with self.assertRaises(RuntimeError):
            self.guard.dispatch("forbidden", [], self.start)
        events = [json.loads(row) for row in self.log.getvalue().splitlines()]
        stop = next(i for i, v in enumerate(events) if v["event"] == "stop")
        self.assertFalse(any(e["event"] == "dispatch" for e in events[stop:]))

    def test_replay_a7_and_recovery(self):
        self.sample(c=85.68, d=88.21, disk=94.62)
        self.assertTrue(self.guard.check())
        self.sample(c=75.05, d=92.23, disk=93.78)
        self.sample()
        self.blocked()
        self.start.assert_not_called()

    def test_same_counter_only(self):
        self.sample(c=93, d=92)
        self.sample(cpu=86)
        self.assertTrue(self.guard.check())
        self.sample(cpu=86)
        self.blocked()

    def test_missing_sample(self):
        self.time += 36
        self.blocked()

    def test_dead_monitor(self):
        self.guard.monitor = Mock()
        self.guard.monitor.is_alive.return_value = False
        self.blocked()

    def test_inflight(self):
        p = self.guard.dispatch("A", [], self.start)
        with self.assertRaises(RuntimeError):
            self.guard.dispatch("B", [], self.start)
        self.sample(free=2.99)
        p.poll.return_value = 0
        self.guard.complete("A")
        self.blocked()
        self.guard.record("cleanup", step="exit")
        self.start.assert_called_once()

    def test_invalid_sample(self):
        self.sample(cpu=float("nan"))
        self.blocked()

    def test_low_preflight(self):
        guard = Guard(self.log, lambda: self.time)
        guard.sample(7.99, 60, 80, 1, 1, 1, 1)
        self.assertTrue(guard.stopped.is_set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
