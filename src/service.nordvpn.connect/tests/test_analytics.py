"""Tests for optional analytics: no live network or privileged socket operations."""
import datetime
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from resources.lib.history import History, read_history, totals, CHECKPOINT
from resources.lib.metrics import cpu_snapshot,cpu_percent,temperature,latency_test,repeat_speed


class Clock:
    def __init__(self):
        # Local time noon, away from daylight-saving transition.
        self.t=datetime.datetime(2026,12,20,12).timestamp()
        self.m=1
    def wall(self):
        return self.t
    def mono(self):
        return self.m
    def advance(self,seconds):
        self.t+=seconds
        self.m+=seconds


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.clock=Clock()
        self.h=History(self.root,self.clock.wall,self.clock.mono)

    def test_periodic_checkpoint_totals_and_final(self):
        self.h.begin("cz206.nordvpn.com","wireguard","eth0")
        self.h.sample((100,200))
        self.clock.advance(CHECKPOINT)
        self.h.sample((1100,700))
        self.assertEqual(totals(read_history(self.root),self.clock.wall())["today"],{"rx_bytes":1000,"tx_bytes":500})
        self.assertEqual((self.root/"metrics_history.json").stat().st_mode & 0o777,0o600)
        self.clock.advance(1)
        self.h.end("disconnected")
        row=read_history(self.root)["sessions"][0]
        self.assertEqual(row["rx_bytes"],1000)
        self.assertEqual(row["duration"],CHECKPOINT)
        self.assertEqual(row["reason"],"disconnected")
        self.assertIsNone(read_history(self.root)["active"])

    def test_restart_recovers_checkpoint_without_double_count(self):
        self.h.begin("cz206.nordvpn.com","wireguard","eth0")
        self.h.sample((10,20))
        self.clock.advance(CHECKPOINT)
        self.h.sample((100,200))
        self.clock.advance(10)
        other=History(self.root,self.clock.wall,self.clock.mono)
        self.assertEqual(other.data["sessions"][0]["reason"],"history_interrupted")
        other.begin("cz206.nordvpn.com","wireguard","eth0")
        other.sample((1000,2000))
        other.sample((1100,2200))
        other.end()
        self.assertEqual(totals(other.data,self.clock.wall())["today"],{"rx_bytes":190,"tx_bytes":380})

    def test_daily_boundary_and_reset(self):
        self.h.begin("cz206.nordvpn.com","wireguard","eth0")
        self.h.sample((100,100))
        self.h.sample((200,300))
        self.clock.advance(86400)
        self.h.sample((300,400))
        self.h.sample((10,10)) # kernel counter reset
        self.h.sample((20,30))
        self.h.sample(None)
        self.h.sample((1000,1000)) # no double-count on missing sample
        self.h.end()
        sums=totals(self.h.data,self.clock.wall())
        self.assertEqual(sums["today"],{"rx_bytes":110,"tx_bytes":120})
        self.assertEqual(sums["month"],{"rx_bytes":210,"tx_bytes":320})

    def test_history_measurement_allowlist_and_retention(self):
        self.h.measurement("speed","cz206","wireguard",{"download":50,"cpu_percent":30,"private_key":"secret"})
        self.assertNotIn("secret",(self.root/"metrics_history.json").read_text())
        self.h.data["measurements"]*=300
        self.h.flush()
        self.assertEqual(len(self.h.data["measurements"]),200)
        self.clock.advance(100*86400)
        self.h.flush()
        self.assertEqual(self.h.data["measurements"],[])

    def test_clear_requires_no_current_session(self):
        self.h.begin("cz206","wireguard","eth0")
        with self.assertRaises(ValueError):
            self.h.clear()
        self.h.end("untrusted error text with secret")
        self.assertEqual(self.h.data["sessions"][0]["reason"],"history_error_end")
        self.h.clear()
        self.assertEqual(read_history(self.root)["sessions"],[])


class MeasurementTests(unittest.TestCase):
    def test_cpu_and_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"stat"
            p.write_text("cpu  100 0 100 800 0 0 0 0 20 0\n")
            a=cpu_snapshot(p)
            p.write_text("cpu  130 0 120 850 0 0 0 0 30 0\n")
            b=cpu_snapshot(p)
            self.assertEqual(cpu_percent(a,b),50)
            self.assertIsNone(cpu_percent(b,a))
            p.write_text("41500")
            self.assertEqual(temperature(p),41.5)

    def test_latency_bound_and_failure(self):
        sock=Mock()
        sock.__enter__=Mock(return_value=sock)
        sock.__exit__=Mock(return_value=False)
        sock.connect.side_effect=[None,OSError(),None,None,None]
        clock=Mock(side_effect=[0,.02,1,2,2.03,3,3.04,4,4.05])
        result=latency_test("10.5.0.2","wgvpnconn",connect_socket=lambda *a:sock,monotonic=clock,pause=lambda _:None)
        self.assertEqual(result["success"],4)
        self.assertEqual(result["failure_percent"],20)
        self.assertEqual(result["median_ms"],35)
        self.assertEqual(sock.setsockopt.call_count,5)
        self.assertEqual(sock.setsockopt.call_args.args[-1],b"wgvpnconn\0")
        self.assertEqual(sock.bind.call_args.args[0],("10.5.0.2",0))
        self.assertEqual(sock.connect.call_args.args[0],("1.1.1.1",443))

    def test_latency_cannot_fallback_when_binding_fails(self):
        sock=Mock()
        sock.__enter__=Mock(return_value=sock)
        sock.__exit__=Mock(return_value=False)
        sock.setsockopt.side_effect=OSError()
        result=latency_test("10.5.0.2","tunvpnconn",connect_socket=lambda *a:sock,pause=lambda _:None)
        self.assertEqual(result["success"],0)
        self.assertEqual(result["error"],"latency_failed")
        sock.connect.assert_not_called()

    def test_repeat_speed_median_and_cpu(self):
        measure=Mock(side_effect=[{"download":60,"upload":15},{"download":40,"upload":8},{"download":50,"upload":10}])
        snapshots=iter([(0,0),(100,70),(100,70),(200,100),(200,100),(300,150)])
        result=repeat_speed("10.5.0.2",rounds=3,measure=measure,snapshot=lambda:next(snapshots))
        self.assertEqual(result["download"],50)
        self.assertEqual(result["upload"],10)
        self.assertEqual(result["download_min"],40)
        self.assertEqual(result["download_max"],60)
        self.assertEqual(result["cpu_percent"],50)
        self.assertEqual(measure.call_count,3)

    def test_cancelled_measurements(self):
        measure=Mock()
        with self.assertRaises(OSError):
            repeat_speed("10.5.0.2",lambda:True,measure=measure)
        measure.assert_not_called()
        with self.assertRaises(OSError):
            latency_test("10.5.0.2","wgvpnconn",lambda:True)
