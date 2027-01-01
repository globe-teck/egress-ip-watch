import contextlib
import io
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import egress_ip_watch as w

ROOT = Path(__file__).resolve().parent
GOOD = "203.0.113.10"
BAD = "192.0.2.20"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.cfg = json.loads((ROOT / "examples/config.json").read_text())
        self.cfg["data_dir"] = str(self.dir / "data")
        self.clock = w.FakeClock()
        self.value = GOOD

    def fetch(self, _cfg):
        if self.value == "ERROR":
            raise w.ProbeError("simulated_error")
        return self.value

    def monitor(self, **changes):
        self.cfg.update(changes)
        return w.Monitor(self.cfg, clock=self.clock, fetch=self.fetch)

    def check(self, monitor, value, wait=0):
        self.value = value
        self.clock.sleep(wait)
        return monitor.check()

    def pending(self):
        return w.read_pending(self.cfg["data_dir"])["alerts"]


class ConfigTests(Base):
    def test_example_is_valid(self):
        self.assertEqual(w.validate_config(self.cfg)["threshold"], 3)

    def test_defaults(self):
        cfg = {k: self.cfg[k] for k in w.REQUIRED}
        result = w.validate_config(cfg)
        for key, value in w.DEFAULTS.items():
            self.assertEqual(result[key], value)

    def test_rejects_invalid_configs(self):
        cases = [
            {"threshold": 0}, {"threshold": True}, {"threshold": 1.5},
            {"cooldown_seconds": -1}, {"cooldown_seconds": float("nan")},
            {"interval_seconds": 0}, {"interval_seconds": float("inf")},
            {"timeout_seconds": -1}, {"max_alerts_per_day": -1},
            {"allowlist": []}, {"allowlist": "203.0.113.10"},
            {"allowlist": ["example.com"]}, {"allowlist": ["198.51.100.3/29"]},
            {"allowlist": [None]}, {"data_dir": ""}, {"timezone": "Not/AZone"},
            {"timezone": 3}, {"proxy": "socks5://localhost:1080"},
            {"proxy": "http://localhost:99999"}, {"proxy": "http://localhost:0"},
            {"proxy": "http://localhost:8080/path"},
            {"proxy": "http://" + "@".join(["example", "localhost:8080"])},
            {"check_url": "file:///etc/hosts"}, {"check_url": "http://"},
            {"check_url": "https://example.com/#fragment"},
            {"unknown": 1},
        ]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(w.ConfigError):
                w.validate_config({**self.cfg, **case})

    def test_missing_and_non_object(self):
        for raw in ([], None, {}):
            with self.subTest(raw=raw), self.assertRaises(w.ConfigError):
                w.validate_config(raw)


class AlertTests(Base):
    def test_exact_cidr_and_ipv6_matches(self):
        m = self.monitor(threshold=1)
        for ip in (GOOD, "198.51.100.0", "198.51.100.7", "2001:db8::1"):
            with self.subTest(ip=ip):
                self.assertEqual(self.check(m, ip)["action"], "ok")
        self.assertEqual(self.pending(), [])

    def test_outside_cidr_is_mismatch(self):
        m = self.monitor(threshold=1)
        self.assertEqual(self.check(m, "198.51.100.8")["result"], "mismatch")

    def test_other_ip_family_is_mismatch(self):
        m = self.monitor(threshold=1, allowlist=[GOOD])
        self.assertEqual(self.check(m, "2001:db8::1")["result"], "mismatch")

    def test_threshold_combines_mismatches_and_errors(self):
        m = self.monitor()
        self.assertEqual(self.check(m, BAD)["action"], "below_threshold")
        self.assertEqual(self.check(m, "ERROR")["action"], "below_threshold")
        result = self.check(m, BAD)
        self.assertEqual(result["action"], "alert")
        alert = self.pending()[0]
        self.assertEqual(alert["consecutive_bad"], 3)
        self.assertEqual(alert["observed_ip"], BAD)
        self.assertEqual(alert["id"], result["alert_id"])
        self.assertTrue(alert["alert_only"])
        self.assertFalse(alert["dry_run"])

    def test_success_resets_consecutive_count(self):
        m = self.monitor()
        for value in (BAD, BAD, GOOD, BAD, BAD):
            self.check(m, value)
        self.assertEqual(self.pending(), [])
        self.assertEqual(self.check(m, BAD)["action"], "alert")

    def test_error_alert_details(self):
        m = self.monitor(threshold=1)
        self.check(m, "ERROR")
        alert = self.pending()[0]
        self.assertEqual(alert["reason"], "error")
        self.assertEqual(alert["error"], "simulated_error")
        self.assertIsNone(alert["observed_ip"])

    def test_unexpected_exception_is_sanitized(self):
        def broken(_cfg):
            raise RuntimeError("sensitive diagnostic text")
        m = w.Monitor({**self.cfg, "threshold": 1}, clock=self.clock, fetch=broken)
        self.assertEqual(m.check()["error"], "probe_error")
        self.assertNotIn("sensitive diagnostic text", json.dumps(self.pending()))

    def test_invalid_probe_result_is_error(self):
        m = self.monitor(threshold=1)
        self.assertEqual(self.check(m, "not-an-ip")["result"], "error")

    def test_cooldown_boundary(self):
        m = self.monitor(threshold=1, cooldown_seconds=60)
        self.assertEqual(self.check(m, BAD)["action"], "alert")
        self.assertEqual(self.check(m, BAD, 59)["action"], "suppressed_cooldown")
        self.assertEqual(self.check(m, BAD, 1)["action"], "alert")

    def test_zero_cooldown(self):
        m = self.monitor(threshold=1, cooldown_seconds=0)
        self.check(m, BAD)
        self.assertEqual(self.check(m, BAD)["action"], "alert")

    def test_recovery_does_not_reset_limits_or_remove_alerts(self):
        m = self.monitor(threshold=1)
        self.check(m, BAD)
        self.check(m, GOOD)
        self.assertEqual(self.check(m, BAD)["action"], "suppressed_cooldown")
        self.assertEqual(len(self.pending()), 1)

    def test_daily_cap_and_next_day(self):
        m = self.monitor(threshold=1, cooldown_seconds=0, max_alerts_per_day=2)
        actions = [self.check(m, BAD)["action"] for _ in range(3)]
        self.assertEqual(actions, ["alert", "alert", "suppressed_daily_cap"])
        self.assertEqual(self.check(m, BAD, 86400)["action"], "alert")
        self.assertEqual(len(self.pending()), 3)

    def test_zero_daily_cap_disables_alerts(self):
        m = self.monitor(threshold=1, max_alerts_per_day=0)
        self.assertEqual(self.check(m, BAD)["action"], "suppressed_daily_cap")
        self.assertEqual(self.pending(), [])

    def test_daily_cap_uses_configured_timezone(self):
        # Fake clock starts at 12:00 UTC, which is 04:00 in America/Los_Angeles.
        m = self.monitor(threshold=1, cooldown_seconds=0, max_alerts_per_day=1,
                         timezone="America/Los_Angeles")
        self.check(m, BAD)
        self.assertEqual(self.check(m, BAD, 12 * 3600)["action"], "suppressed_daily_cap")
        result = self.check(m, BAD, 8 * 3600)
        self.assertEqual(result["action"], "alert")
        self.assertTrue(result["checked_at"].startswith("2026-01-02T00:00:00"))

    def test_clock_moving_back_does_not_reset_cap(self):
        m = self.monitor(threshold=1, cooldown_seconds=60, max_alerts_per_day=2)
        self.check(m, BAD)
        self.assertEqual(self.check(m, BAD, -10)["action"], "suppressed_cooldown")
        self.check(m, BAD, 100)
        self.assertEqual(self.check(m, BAD, -86400)["action"], "suppressed_daily_cap")

    def test_state_persists_across_instances(self):
        self.check(self.monitor(threshold=2), BAD)
        self.assertEqual(self.check(self.monitor(), BAD)["action"], "alert")
        self.assertEqual(self.check(self.monitor(), BAD)["action"], "suppressed_cooldown")

    def test_corrupt_state_fails_without_reset(self):
        m = self.monitor(threshold=1)
        self.check(m, BAD)
        path = Path(self.cfg["data_dir"]) / "state.json"
        for content in ("broken", "[]", '{"consecutive_bad": 0}'):
            path.write_text(content)
            with self.subTest(content=content), self.assertRaises(w.ConfigError):
                self.check(m, BAD)
            self.assertEqual(path.read_text(), content)
        self.assertEqual(len(self.pending()), 1)

    def test_files_are_private(self):
        self.check(self.monitor(threshold=1), BAD)
        directory = Path(self.cfg["data_dir"])
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        for name in ("state.json", "pending-alerts.json"):
            self.assertEqual(stat.S_IMODE((directory / name).stat().st_mode), 0o600)

    def test_atomic_write_cleans_up_after_failure(self):
        path = self.dir / "output.json"
        w.atomic_write(path, {"a": 1})
        with mock.patch("egress_ip_watch.os.replace", side_effect=OSError("failed")):
            with self.assertRaises(OSError):
                w.atomic_write(path, {"a": 2})
        self.assertEqual(json.loads(path.read_text()), {"a": 1})
        self.assertEqual(list(self.dir.iterdir()), [path])

    def test_acknowledge_selected_and_keep_limits(self):
        m = self.monitor(threshold=1, cooldown_seconds=0)
        first = self.check(m, BAD)["alert_id"]
        second = self.check(m, BAD)["alert_id"]
        self.assertEqual(w.acknowledge(self.cfg["data_dir"], [first]), 1)
        self.assertEqual([a["id"] for a in self.pending()], [second])
        self.assertEqual(w.acknowledge(self.cfg["data_dir"], all_alerts=True), 1)
        self.check(m, BAD)
        self.assertEqual(self.check(m, BAD)["action"], "suppressed_daily_cap")

    def test_missing_directory_pending_is_empty(self):
        self.assertEqual(self.pending(), [])
        self.assertEqual(w.acknowledge(self.cfg["data_dir"], all_alerts=True), 0)
        self.assertFalse(Path(self.cfg["data_dir"]).exists())

    def test_corrupt_pending_is_preserved(self):
        m = self.monitor(threshold=1)
        self.check(m, GOOD)
        path = Path(self.cfg["data_dir"]) / "pending-alerts.json"
        path.write_text("{}")
        with self.assertRaises(w.ConfigError):
            self.check(m, BAD)
        self.assertEqual(path.read_text(), "{}")


class SimulationTests(Base):
    def test_dry_run_is_offline_and_isolated(self):
        with mock.patch.object(w, "probe", side_effect=AssertionError("network used")):
            result = w.simulate(self.cfg, [BAD, "ERROR", BAD, GOOD])
        self.assertTrue(result["dry_run"])
        self.assertFalse(Path(self.cfg["data_dir"]).exists())
        alerts = result["pending_alerts"]["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0]["dry_run"])
        self.assertEqual(result["checks"][2]["checked_at"], "2026-01-01T12:05:00+00:00")

    def test_dry_run_preserves_existing_state(self):
        self.check(self.monitor(), BAD)
        path = Path(self.cfg["data_dir"]) / "state.json"
        before = path.read_bytes()
        w.simulate(self.cfg, [GOOD])
        self.assertEqual(path.read_bytes(), before)

    def test_invalid_scenarios(self):
        for scenario in ([], {}, [1], ["bad"], [{"result": GOOD, "wait_seconds": -1}],
                         [{"result": GOOD, "extra": 1}]):
            with self.subTest(scenario=scenario), self.assertRaises(w.ConfigError):
                w.simulate(self.cfg, scenario)


class ProxyTests(Base):
    def setUp(self):
        super().setUp()
        self.response = (200, GOOD.encode())
        self.requests = []
        self.delay = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append(("GET", self.path, self.headers.get("Host")))
                if outer.delay:
                    time.sleep(outer.delay)
                status, body = outer.response
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    self.send_response(status)
                    if status == 302:
                        self.send_header("Location", "http://example.com/elsewhere")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def do_CONNECT(self):
                outer.requests.append(("CONNECT", self.path, None))
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("localhost", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.cfg.update({
            "proxy": f"http://localhost:{self.server.server_port}",
            "check_url": "http://ip.example.com/check?format=text",
        })

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_plain_text_through_proxy(self):
        self.assertEqual(w.probe(w.validate_config(self.cfg)), GOOD)
        self.assertEqual(self.requests, [
            ("GET", "http://ip.example.com/check?format=text", "ip.example.com")
        ])

    def test_json_response(self):
        self.response = (200, b'{"ip":"2001:0db8::1"}')
        self.assertEqual(w.probe(self.cfg), "2001:db8::1")

    def test_environment_cannot_bypass_proxy(self):
        with mock.patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*",
                                          "http_proxy": "http://localhost:1"}):
            self.assertEqual(w.probe(self.cfg), GOOD)
        self.assertEqual(len(self.requests), 1)

    def test_https_uses_connect_and_fails_closed(self):
        self.cfg["check_url"] = "https://ip.example.com/"
        with self.assertRaisesRegex(w.ProbeError, "connection_error"):
            w.probe(self.cfg)
        self.assertEqual(self.requests, [("CONNECT", "ip.example.com:443", None)])

    def test_redirect_is_error(self):
        self.response = (302, b"")
        with self.assertRaisesRegex(w.ProbeError, "http_status_302"):
            w.probe(self.cfg)
        self.assertEqual(len(self.requests), 1)

    def test_bad_responses(self):
        for body, error in (
            (b"<html>error</html>", "invalid_response"),
            (b'{"wrong":"203.0.113.10"}', "invalid_response"),
            (b'{"ip": 1}', "invalid_response"),
            (b"\xff", "invalid_response"),
            (b"x" * 4097, "response_too_large"),
        ):
            self.response = (200, body)
            with self.subTest(body=body[:20]), self.assertRaisesRegex(w.ProbeError, error):
                w.probe(self.cfg)

    def test_timeout(self):
        self.delay = 0.2
        self.cfg["timeout_seconds"] = 0.05
        with self.assertRaisesRegex(w.ProbeError, "timeout"):
            w.probe(self.cfg)

    def test_unavailable_proxy_raises_alert(self):
        self.cfg.update({"threshold": 1})
        with mock.patch("http.client.HTTPConnection.connect", side_effect=ConnectionRefusedError()):
            result = w.Monitor(self.cfg, clock=self.clock).check()
        self.assertEqual(result["action"], "alert")
        self.assertEqual(result["error"], "connection_error")

    def test_https_tunnel_and_tls_verification(self):
        self.cfg["check_url"] = "https://ip.example.com/ip"
        with mock.patch("http.client.HTTPSConnection") as factory:
            conn = factory.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.read.return_value = GOOD.encode()
            self.assertEqual(w.probe(self.cfg), GOOD)
            conn.set_tunnel.assert_called_once_with("ip.example.com", 443)
            context = factory.call_args.kwargs["context"]
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, w.ssl.CERT_REQUIRED)
            conn.close.assert_called_once()


class CLITests(Base):
    def setUp(self):
        super().setUp()
        self.config = self.dir / "config.json"
        self.config.write_text(json.dumps(self.cfg))

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "egress_ip_watch.py"), "--config", str(self.config), *args],
            capture_output=True, text=True, timeout=20,
        )

    def test_cli_huge_threshold_is_config_error(self):
        cfg = {**self.cfg, "threshold": 10 ** 400}
        with self.assertRaisesRegex(w.ConfigError, "threshold"):
            w.validate_config(cfg)
        self.config.write_text(json.dumps(cfg))
        proc = self.run_cli("dry-run", "--scenario", str(ROOT / "examples/scenario.json"))
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("egress-ip-watch: threshold", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_cli_huge_wait_seconds_is_config_error(self):
        scenario = self.dir / "scenario.json"
        for value in (10 ** 400, 10 ** 300, 10 ** 20, 1e300, 253402300800):
            with self.subTest(value=str(value)[:10]):
                data = [GOOD, {"result": GOOD, "wait_seconds": value}]
                with self.assertRaises(w.ConfigError):
                    w.simulate(self.cfg, data)
                scenario.write_text(json.dumps(data))
                proc = self.run_cli("dry-run", "--scenario", str(scenario))
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("egress-ip-watch:", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)

    def test_cli_dry_run(self):
        proc = self.run_cli("dry-run", "--scenario", str(ROOT / "examples/scenario.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(json.loads(proc.stdout)["pending_alerts"]["alerts"]), 4)
        self.assertFalse(Path(self.cfg["data_dir"]).exists())

    def test_cli_invalid_config_exit(self):
        self.config.write_text("not json")
        proc = self.run_cli("once")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("egress-ip-watch:", proc.stderr)

    def test_cli_once_pending_and_ack(self):
        self.config.write_text(json.dumps({**self.cfg, "threshold": 1}))
        with mock.patch.object(w, "probe", return_value=BAD), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(w.main(["--config", str(self.config), "once"]), 1)
        pending = json.loads(self.run_cli("pending").stdout)
        self.assertEqual(len(pending["alerts"]), 1)
        ack = self.run_cli("ack", "--id", pending["alerts"][0]["id"])
        self.assertEqual(json.loads(ack.stdout), {"acknowledged": 1})
        with mock.patch.object(w, "probe", return_value=GOOD), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(w.main(["--config", str(self.config), "once"]), 0)

    def test_loop_interval_and_count(self):
        m = self.monitor(interval_seconds=3)
        start = self.clock.now()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(w.run_loop(m, count=3), 0)
        self.assertEqual(self.clock.now() - start, 6)

    def test_loop_stops_on_signal_and_restores_handler(self):
        m = self.monitor()
        previous = signal.getsignal(signal.SIGTERM)

        def stop_sleep(_seconds):
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)

        m.clock = mock.Mock()
        m.clock.now.side_effect = self.clock.now
        m.clock.sleep.side_effect = stop_sleep
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(w.run_loop(m), 0)
        self.assertEqual(len(output.getvalue().splitlines()), 1)
        self.assertEqual(signal.getsignal(signal.SIGTERM), previous)

    def test_invalid_loop_count(self):
        proc = self.run_cli("loop", "--count", "0")
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
