import datetime as dt
import io
import json
import unittest
from unittest.mock import Mock
from lab_guard import Guard
from release_checks import check_network, check_result, run_steps


class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        self.now=0
        self.log=io.StringIO()
        self.guard=Guard(self.log,lambda:self.now)
        self.guard.sample(10,50,50,5,5,5,5)
        self.now=30
        self.guard.sample(10,50,50,5,5,5,5)

    def test_stop_in_loop(self):
        for fault in ('exit','invalid','late','cancel','monitor','timeout'):
            for pos in range(3):
                with self.subTest(fault=fault,pos=pos):
                    self.setUp()
                    started=[]
                    def step(name,i):
                        def start(_):
                            started.append(i)
                            return Mock(poll=lambda: 1 if i==pos and fault=='exit' else 0)
                        self.guard.dispatch(name, [], start)
                        self.guard.complete(name)
                        if i==pos:
                            if fault=='invalid': return False
                            if fault=='late': self.guard.stop('alarm')
                            if fault=='cancel': raise InterruptedError()
                            if fault=='timeout': raise TimeoutError()
                            if fault=='monitor':
                                self.guard.monitor=Mock()
                                self.guard.monitor.is_alive.return_value=False
                        return True
                    with self.assertRaises((ValueError,RuntimeError,OSError)):
                        run_steps(self.guard,[(str(i),i) for i in range(3)],step)
                    self.assertEqual(started,list(range(pos+1)))
                    self.assertTrue(self.guard.stopped.is_set())

    def short(self,seconds,peak):
        for _ in range(seconds):
            self.now+=1
            if self.now%30==0: self.guard.sample(10,50,50,5,5,5,5)
            self.guard.supplement(10,{'c':50,'d':50},{'cpu':5,'c':5,'d':5,'disk0':peak})

    def test_pause_recovery(self):
        self.short(3,90)
        self.assertIsNotNone(self.guard.paused_at)
        with self.assertRaises(RuntimeError): self.guard.dispatch('busy',[],Mock())
        self.short(10,69)
        self.assertIsNotNone(self.guard.paused_at)
        self.short(1,69)
        self.assertIsNone(self.guard.paused_at)

    def test_busy_timeout(self):
        self.short(63,90)
        self.assertEqual(self.guard.reason,'busy_timeout')

    def test_evidence(self):
        now=dt.datetime.now(dt.timezone.utc)
        assertion=dict(name='sample',passed=True)
        data=dict(id='B01',candidateVersion='v',commitSha='abc',capturedUtc=now.isoformat(),
                  passed=True,assertionCount=1,passedCount=1,failedCount=0,assertions=[assertion])
        def verify(raw):return check_result(raw,'B01','v','abc',['sample'],now,now)
        self.assertEqual(verify(json.dumps(data)),data)
        for change in [dict(id='B02'),dict(commitSha='wrong'),dict(candidateVersion='wrong'),
                       dict(assertions=[]),dict(assertions=[assertion]*2),dict(assertions=[dict(name='wrong',passed=True)]),
                       dict(assertions=[dict(name='sample',passed=False)]),dict(passedCount=True),dict(failedCount=1),
                       dict(capturedUtc=(now-dt.timedelta(seconds=1)).isoformat())]:
            with self.assertRaises(ValueError):verify(json.dumps(data|change))
        for bad in ['', '{', '{"id":1,"id":2}']:
            with self.assertRaises(ValueError):verify(bad)

    def test_network(self):
        row=dict(ifIndex=4,isTunnelOrVirtual=False,isUp=True,ipv4Count=1,gatewayCount=1)
        core=dict(physicalAdapters=[row],virtualOrTunnelAdapters=[],recommendedPhysicalIfIndex=4,
                  recommendedQualified=True,hostTunnelDetected=False,fakeIpDetected=False,
                  systemProxyEnabled=True,systemProxyConfigured=True)
        system=dict(upAdapters=[dict(ifIndex=4,Virtual=False,Status='Up')],ipv4DefaultRoutes=[dict(ifIndex=4)],
                    systemProxyEnabled=True,systemProxyConfigured=True)
        check_network(core,system)
        for change in [dict(physicalAdapters=[]),dict(physicalAdapters=[row,row]),dict(recommendedPhysicalIfIndex=9),
                       dict(systemProxyServer='private'),dict(systemProxyEnabled=False),dict(physicalAdapters=[row|dict(isTunnelOrVirtual=True)])]:
            with self.assertRaises(ValueError):check_network(core|change,system)
        with self.assertRaises(ValueError):check_network(core,system|dict(ipv4DefaultRoutes=[]))
        check_network(core|dict(recommendedPhysicalIfIndex=None,recommendedQualified=False),system|dict(ipv4DefaultRoutes=[]))


if __name__=='__main__':
    unittest.main(verbosity=2)
