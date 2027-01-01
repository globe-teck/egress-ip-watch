#!/usr/bin/env python3
"""Alert-only monitor for a proxy's exit IP address. Python 3.10+, stdlib only."""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import signal
import ssl
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

DEFAULTS = {
    "data_dir": "egress-data",
    "interval_seconds": 150,
    "timeout_seconds": 10,
    "threshold": 3,
    "cooldown_seconds": 1800,
    "max_alerts_per_day": 3,
    "timezone": "UTC",
}
REQUIRED = {"proxy", "check_url", "allowlist"}


class ConfigError(ValueError):
    """Invalid configuration or corrupted local state."""


class ProbeError(Exception):
    """A failed probe. The message is a category, never raw response data."""


def parse_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected an IP address")
    return ipaddress.ip_address(value.strip())


def validate_url(value, name, schemes):
    if not isinstance(value, str) or not value or any(c.isspace() or ord(c) < 32 for c in value):
        raise ConfigError(f"{name} must be a URL without whitespace")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ConfigError(f"{name} is not a valid URL") from exc
    if parts.scheme not in schemes or not parts.hostname:
        raise ConfigError(f"{name} must use {' or '.join(schemes)} and include a host")
    if parts.username is not None or parts.password is not None:
        raise ConfigError(f"{name} must not contain credentials")
    if parts.fragment:
        raise ConfigError(f"{name} must not contain a fragment")
    if port == 0:
        raise ConfigError(f"{name} has an invalid port")
    return parts


def number(value, name, minimum, integer=False):
    kinds = (int,) if integer else (int, float)
    if isinstance(value, bool) or not isinstance(value, kinds):
        raise ConfigError(f"{name} must be {'an integer' if integer else 'a number'}")
    try:
        finite = math.isfinite(value)
    except OverflowError as exc:
        raise ConfigError(f"{name} must be a finite value >= {minimum}") from exc
    if not finite or value < minimum:
        raise ConfigError(f"{name} must be a finite value >= {minimum}")


def validate_config(raw):
    if not isinstance(raw, dict):
        raise ConfigError("configuration must be a JSON object")
    missing = REQUIRED - raw.keys()
    unknown = raw.keys() - REQUIRED - DEFAULTS.keys()
    if missing:
        raise ConfigError("missing configuration keys: " + ", ".join(sorted(missing)))
    if unknown:
        raise ConfigError("unknown configuration keys: " + ", ".join(sorted(unknown)))
    cfg = {**DEFAULTS, **raw}
    proxy = validate_url(cfg["proxy"], "proxy", ("http",))
    if proxy.path not in ("", "/") or proxy.query:
        raise ConfigError("proxy must not contain a path or query")
    validate_url(cfg["check_url"], "check_url", ("http", "https"))
    allowlist = cfg["allowlist"]
    if not isinstance(allowlist, list) or not allowlist:
        raise ConfigError("allowlist must be a non-empty list of IP addresses or CIDR networks")
    networks = []
    for entry in allowlist:
        try:
            if not isinstance(entry, str) or "%" in entry:
                raise ValueError()
            networks.append(ipaddress.ip_network(entry, strict=True))
        except ValueError as exc:
            raise ConfigError("allowlist contains an invalid IP address or CIDR network") from exc
    if not isinstance(cfg["data_dir"], str) or not cfg["data_dir"]:
        raise ConfigError("data_dir must be a non-empty path")
    number(cfg["threshold"], "threshold", 1, integer=True)
    number(cfg["max_alerts_per_day"], "max_alerts_per_day", 0, integer=True)
    number(cfg["cooldown_seconds"], "cooldown_seconds", 0)
    for key in ("interval_seconds", "timeout_seconds"):
        number(cfg[key], key, 0)
        if cfg[key] == 0:
            raise ConfigError(f"{key} must be greater than 0")
    try:
        ZoneInfo(cfg["timezone"])
    except (ZoneInfoNotFoundError, ValueError, TypeError) as exc:
        raise ConfigError("timezone is not a known IANA time zone") from exc
    return cfg


def load_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read JSON from {Path(path).name}: {type(exc).__name__}") from exc


def atomic_write(path, data):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def locked(data_dir):
    directory = Path(data_dir)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(directory / "monitor.lock", os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(fd, "a") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield directory
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def authority(host, port, default_port):
    display = f"[{host}]" if ":" in host else host
    return display if port in (None, default_port) else f"{display}:{port}"


def probe(cfg):
    """Request the exit IP through the configured proxy, with no direct fallback."""
    proxy = urlsplit(cfg["proxy"])
    target = urlsplit(cfg["check_url"])
    proxy_host, proxy_port = proxy.hostname, proxy.port or 80
    path = target.path or "/"
    if target.query:
        path += "?" + target.query
    connection = None
    try:
        if target.scheme == "https":
            connection = http.client.HTTPSConnection(
                proxy_host, proxy_port, timeout=cfg["timeout_seconds"],
                context=ssl.create_default_context(),
            )
            connection.set_tunnel(target.hostname, target.port or 443)
            request_target = path
            host_header = authority(target.hostname, target.port, 443)
        else:
            connection = http.client.HTTPConnection(
                proxy_host, proxy_port, timeout=cfg["timeout_seconds"]
            )
            host_header = authority(target.hostname, target.port, 80)
            request_target = f"http://{host_header}{path}"
        connection.request(
            "GET", request_target,
            headers={
                "Host": host_header,
                "User-Agent": "egress-ip-watch/1.0",
                "Accept": "application/json, text/plain",
                "Cache-Control": "no-cache",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        if response.status != 200:
            # Redirects are deliberately not followed.
            raise ProbeError(f"http_status_{response.status}")
        body = response.read(4097)
        if len(body) > 4096:
            raise ProbeError("response_too_large")
        try:
            text = body.decode("utf-8").strip()
            if text.startswith("{"):
                value = json.loads(text)["ip"]
            else:
                value = text
            return str(parse_ip(value))
        except (UnicodeError, ValueError, KeyError, TypeError) as exc:
            raise ProbeError("invalid_response") from exc
    except (ssl.SSLError,) as exc:
        raise ProbeError("tls_error") from exc
    except (TimeoutError,) as exc:
        raise ProbeError("timeout") from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        raise ProbeError("connection_error") from exc
    finally:
        if connection is not None:
            connection.close()


class SystemClock:
    def now(self):
        return time.time()

    def sleep(self, seconds):
        time.sleep(seconds)


class FakeClock:
    def __init__(self, start=None):
        self.current = (
            dt.datetime(2026, 1, 1, 12, 0, tzinfo=dt.timezone.utc).timestamp()
            if start is None else start
        )

    def now(self):
        return self.current

    def sleep(self, seconds):
        self.current += seconds


def initial_state():
    return {
        "consecutive_bad": 0,
        "last_alert_at": None,
        "alert_day": None,
        "alerts_today": 0,
    }


def load_state(directory):
    path = directory / "state.json"
    if not path.exists():
        return initial_state()
    state = load_json(path)
    try:
        if not isinstance(state, dict) or set(state) != set(initial_state()):
            raise ValueError()
        number(state["consecutive_bad"], "consecutive_bad", 0, integer=True)
        number(state["alerts_today"], "alerts_today", 0, integer=True)
        if state["last_alert_at"] is not None:
            number(state["last_alert_at"], "last_alert_at", 0)
        if state["alert_day"] is not None:
            dt.date.fromisoformat(state["alert_day"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise ConfigError("state.json is invalid; review it before resetting counters") from exc
    return state


def load_pending(directory):
    path = directory / "pending-alerts.json"
    if not path.exists():
        return {"schema_version": 1, "alerts": []}
    data = load_json(path)
    if (
        not isinstance(data, dict)
        or data.get("schema_version") != 1
        or not isinstance(data.get("alerts"), list)
        or any(not isinstance(a, dict) or not isinstance(a.get("id"), str) for a in data["alerts"])
    ):
        raise ConfigError("pending-alerts.json is invalid")
    return data


class Monitor:
    def __init__(self, cfg, clock=None, fetch=None, dry_run=False):
        self.cfg = validate_config(cfg)
        self.clock = clock or SystemClock()
        self.fetch = fetch or probe
        self.dry_run = dry_run
        self.networks = [ipaddress.ip_network(x, strict=True) for x in self.cfg["allowlist"]]
        self.tz = ZoneInfo(self.cfg["timezone"])

    def check(self):
        directory = Path(self.cfg["data_dir"])
        # Probe before locking so acknowledgement is not blocked by network I/O.
        observed, error = None, None
        try:
            observed = str(parse_ip(self.fetch(self.cfg)))
        except ProbeError as exc:
            error = str(exc)
        except Exception:
            error = "probe_error"

        with locked(directory) as directory:
            state = load_state(directory)
            pending = load_pending(directory)
            now = self.clock.now()
            local = dt.datetime.fromtimestamp(now, self.tz)
            day = local.date().isoformat()
            if state["alert_day"] is None or day > state["alert_day"]:
                state["alert_day"] = day
                state["alerts_today"] = 0

            ok = observed is not None and any(
                parse_ip(observed) in network for network in self.networks
            )
            reason = "ok" if ok else ("error" if observed is None else "mismatch")
            state["consecutive_bad"] = 0 if ok else state["consecutive_bad"] + 1
            action = "ok" if ok else "below_threshold"
            alert_id = None
            if not ok and state["consecutive_bad"] >= self.cfg["threshold"]:
                last = state["last_alert_at"]
                if state["alerts_today"] >= self.cfg["max_alerts_per_day"]:
                    action = "suppressed_daily_cap"
                elif last is not None and now - last < self.cfg["cooldown_seconds"]:
                    action = "suppressed_cooldown"
                else:
                    action = "alert"
                    alert_id = str(uuid.uuid4())
                    pending["alerts"].append({
                        "id": alert_id,
                        "created_at": local.isoformat(),
                        "reason": reason,
                        "observed_ip": observed,
                        "error": error,
                        "allowlist": list(self.cfg["allowlist"]),
                        "consecutive_bad": state["consecutive_bad"],
                        "dry_run": self.dry_run,
                        "alert_only": True,
                        "message": "Proxy exit check failed repeatedly. No services were restarted.",
                    })
                    # Persist the alert first so a crash cannot silently lose it.
                    atomic_write(directory / "pending-alerts.json", pending)
                    state["last_alert_at"] = now
                    state["alerts_today"] += 1
            atomic_write(directory / "state.json", state)
            return {
                "checked_at": local.isoformat(),
                "result": reason,
                "observed_ip": observed,
                "error": error,
                "consecutive_bad": state["consecutive_bad"],
                "action": action,
                "alert_id": alert_id,
            }


def read_pending(data_dir):
    directory = Path(data_dir)
    if not directory.exists():
        return {"schema_version": 1, "alerts": []}
    with locked(directory):
        return load_pending(directory)


def acknowledge(data_dir, ids=None, all_alerts=False):
    directory = Path(data_dir)
    if not directory.exists():
        return 0
    with locked(directory):
        pending = load_pending(directory)
        selected = set(ids or [])
        remaining = [
            a for a in pending["alerts"]
            if not all_alerts and a["id"] not in selected
        ]
        removed = len(pending["alerts"]) - len(remaining)
        pending["alerts"] = remaining
        atomic_write(directory / "pending-alerts.json", pending)
        return removed


def simulate(cfg, scenario):
    """Run a scenario offline with a fake clock and disposable state."""
    cfg = validate_config(cfg)
    if not isinstance(scenario, list) or not scenario:
        raise ConfigError("scenario must be a non-empty JSON list")
    steps = []
    for item in scenario:
        if isinstance(item, str):
            item = {"result": item}
        if not isinstance(item, dict) or set(item) - {"result", "wait_seconds"}:
            raise ConfigError("each scenario step needs a result and optional wait_seconds")
        result = item.get("result")
        wait = item.get("wait_seconds", cfg["interval_seconds"])
        number(wait, "wait_seconds", 0)
        if result != "ERROR":
            try:
                result = str(parse_ip(result))
            except ValueError as exc:
                raise ConfigError("scenario result must be an IP address or ERROR") from exc
        steps.append((result, wait))

    clock = FakeClock()
    results = []
    current = [None]

    def fake_fetch(_cfg):
        if current[0] == "ERROR":
            raise ProbeError("simulated_error")
        return current[0]

    with tempfile.TemporaryDirectory(prefix="egress-ip-watch-") as tmp:
        monitor = Monitor({**cfg, "data_dir": tmp}, clock=clock, fetch=fake_fetch, dry_run=True)
        for index, (result, wait) in enumerate(steps):
            if index:
                clock.sleep(wait)
            current[0] = result
            try:
                dt.datetime.fromtimestamp(clock.now(), monitor.tz)
            except (OverflowError, OSError, ValueError) as exc:
                raise ConfigError(
                    "simulated time is out of range; reduce wait_seconds or interval_seconds"
                ) from exc
            results.append(monitor.check())
        pending = load_pending(Path(tmp))
    return {"dry_run": True, "checks": results, "pending_alerts": pending}


def emit(value):
    print(json.dumps(value), flush=True)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, help="JSON configuration file")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("once", help="run one check; exit 0 if allowed, 1 otherwise")
    loop = sub.add_parser("loop", help="check repeatedly until stopped")
    loop.add_argument("--count", type=int, help="stop after this many checks")
    dry = sub.add_parser("dry-run", help="simulate offline with a fake clock")
    dry.add_argument("--scenario", required=True, help="JSON list of simulated results")
    sub.add_parser("pending", help="print unacknowledged alerts as JSON")
    ack = sub.add_parser("ack", help="remove acknowledged alerts; keep rate-limit counters")
    group = ack.add_mutually_exclusive_group(required=True)
    group.add_argument("--id", action="append", dest="ids", help="alert ID; may be repeated")
    group.add_argument("--all", action="store_true", help="acknowledge all current alerts")
    return parser


def run_loop(monitor, count=None):
    stop = [False]

    def handle_signal(_signum, _frame):
        stop[0] = True

    previous = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        previous[sig] = signal.signal(sig, handle_signal)
    try:
        completed = 0
        last = None
        while not stop[0] and (count is None or completed < count):
            last = monitor.check()
            emit(last)
            completed += 1
            if count is not None and completed >= count:
                break
            remaining = monitor.cfg["interval_seconds"]
            # Short waits allow prompt shutdown without signalling other processes.
            while remaining > 0 and not stop[0]:
                chunk = min(remaining, 1)
                monitor.clock.sleep(chunk)
                remaining -= chunk
        return 0 if last is None or last["result"] == "ok" else 1
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = validate_config(load_json(args.config))
        if args.command == "dry-run":
            print(json.dumps(simulate(cfg, load_json(args.scenario)), indent=2))
            return 0
        if args.command == "pending":
            print(json.dumps(read_pending(cfg["data_dir"]), indent=2))
            return 0
        if args.command == "ack":
            emit({"acknowledged": acknowledge(cfg["data_dir"], args.ids, args.all)})
            return 0
        monitor = Monitor(cfg)
        if args.command == "once":
            result = monitor.check()
            emit(result)
            return 0 if result["result"] == "ok" else 1
        if args.count is not None and args.count < 1:
            raise ConfigError("--count must be at least 1")
        return run_loop(monitor, args.count)
    except (ConfigError, OSError) as exc:
        print(f"egress-ip-watch: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
