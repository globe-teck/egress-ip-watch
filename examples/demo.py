#!/usr/bin/env python3
"""Offline demo: simulated timeline followed by checks through a local proxy."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import egress_ip_watch as watch


def cli(config, *args, expected=(0,)):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "egress_ip_watch.py"), "--config", str(config), *args],
        capture_output=True, text=True, timeout=30,
    )
    if proc.returncode not in expected:
        raise RuntimeError(f"command {args[0]} failed ({proc.returncode}): {proc.stderr}{proc.stdout}")
    return json.loads(proc.stdout)


def main():
    simulation = cli(ROOT / "examples/config.json", "dry-run",
                     "--scenario", str(ROOT / "examples/scenario.json"))
    print("Simulated timeline (fake clock):")
    for check in simulation["checks"]:
        print(f"  {check['checked_at']}  {check['result']:<8}  {check['action']}")
    actions = [c["action"] for c in simulation["checks"]]
    assert actions == [
        "ok", "below_threshold", "below_threshold", "alert",
        "suppressed_cooldown", "alert", "alert",
        "suppressed_daily_cap", "alert", "ok",
    ], actions

    current = {"ip": "203.0.113.10"}

    class Proxy(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"ip": current["ip"]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("localhost", 0), Proxy)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="egress-demo-") as tmp:
            cfg = json.loads((ROOT / "examples/config.json").read_text())
            cfg.update({
                "proxy": f"http://localhost:{server.server_port}",
                "check_url": "http://ip.example.com/",
                "data_dir": str(Path(tmp) / "data"),
                "threshold": 2,
            })
            config = Path(tmp) / "config.json"
            config.write_text(json.dumps(cfg))
            print("Checks through a temporary local proxy:")
            for ip in ("203.0.113.10", "192.0.2.20", "192.0.2.20"):
                current["ip"] = ip
                result = cli(config, "once", expected=(0, 1))
                print(f"  {result['observed_ip']}  {result['action']}")
            pending = cli(config, "pending")
            assert len(pending["alerts"]) == 1
            print("pending-alerts.json:")
            print(json.dumps(pending, indent=2))
            alert_id = pending["alerts"][0]["id"]
            assert cli(config, "ack", "--id", alert_id) == {"acknowledged": 1}
            assert cli(config, "pending")["alerts"] == []
            print("Alert acknowledged. Nothing was restarted.")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
