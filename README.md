# egress-ip-watch

**AI Researcher & Founder at Globe Teck** · Python: basic

Detect when traffic sent through an HTTP proxy leaves through an unexpected IP address, or when the proxy stops responding.

`egress-ip-watch` is a zero-dependency Python 3 monitor (stdlib only) for Linux and macOS. It checks a proxy's exit IP on a fixed interval against an allowlist of IP addresses and CIDR networks. After repeated mismatches or errors, it writes a JSON alert file for a person or an agent to read. It is **alert-only**: it never restarts processes, changes routes, or falls back to a direct connection.

## How it works

```mermaid
flowchart LR
    Clock["Interval timer"] --> Probe["Check exit IP through proxy"]
    Probe --> Compare{"IP in allowlist?"}
    Compare -->|"yes"| Reset["Reset consecutive failures"]
    Compare -->|"mismatch or error"| Count["Increment consecutive failures"]
    Count --> Limits{"Threshold reached and within alert limits?"}
    Limits -->|"no"| Wait["Wait for next check"]
    Limits -->|"yes"| Alerts["pending-alerts.json"]
    Alerts --> Agent["Person or agent reads alert"]
    Agent --> Ack["Acknowledge alert by ID"]
```

## Quick start

Requires Python 3.10+ on Linux or macOS. No pip packages are needed.

```bash
git clone https://github.com/globe-teck/egress-ip-watch.git
cd egress-ip-watch

# Run the unit tests (44 tests)
python3 -m unittest -v test_egress_ip_watch.py

# Run the demo: a simulated timeline, then checks through a temporary local proxy
bash examples/demo.sh

# Simulate a scenario with a fake clock
python3 egress_ip_watch.py --config examples/config.json dry-run --scenario examples/scenario.json
```

The examples use documentation-only IP addresses and example domains.

## Usage

Copy the example configuration and set your own proxy, IP-check service, and allowlist:

```bash
cp examples/config.json config.local.json
```

```json
{
  "proxy": "http://localhost:8080",
  "check_url": "https://ip.example.com/",
  "allowlist": ["203.0.113.10", "198.51.100.0/29", "2001:db8::/48"],
  "data_dir": "egress-data",
  "interval_seconds": 150,
  "timeout_seconds": 10,
  "threshold": 3,
  "cooldown_seconds": 1800,
  "max_alerts_per_day": 3,
  "timezone": "UTC"
}
```

Run continuously or perform a single check from a scheduler:

```bash
python3 egress_ip_watch.py --config config.local.json loop
python3 egress_ip_watch.py --config config.local.json once

# Read alerts for an agent to handle
python3 egress_ip_watch.py --config config.local.json pending

# Acknowledge specific alerts (or use ack --all)
python3 egress_ip_watch.py --config config.local.json ack --id 8f14e45f-ceea-467a-9b3e-4c1a2b3c4d5e
```

`loop --count 5` stops after five checks. The interval starts after each check finishes. `SIGINT` and `SIGTERM` stop only the monitor itself.

### Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| `proxy` | required | Unauthenticated HTTP proxy. HTTPS checks use an HTTP CONNECT tunnel. |
| `check_url` | required | Service that returns the caller's IP as plain text or as JSON, for example `{"ip": "203.0.113.10"}`. |
| `allowlist` | required | Non-empty list of IPv4 or IPv6 addresses and CIDR networks. CIDRs must be written as network addresses. |
| `data_dir` | `egress-data` | Directory for state and pending alerts, relative to the current working directory unless absolute. |
| `interval_seconds` | `150` | Delay between checks in `loop` mode. |
| `timeout_seconds` | `10` | Socket timeout for each probe. |
| `threshold` | `3` | Number of consecutive mismatches or errors before an alert. |
| `cooldown_seconds` | `1800` | Minimum time between alerts. |
| `max_alerts_per_day` | `3` | Maximum alerts per calendar day. `0` disables alert creation. |
| `timezone` | `UTC` | IANA time zone used for timestamps and the daily reset. |

## Alert behavior

- A mismatch and an error both increase the same consecutive-failure counter. A successful check resets it to zero.
- Once the threshold is reached, the monitor creates an alert unless the cooldown or daily cap suppresses it. If the problem continues, a later check can alert when those limits allow.
- Counters, cooldown, and daily usage persist across restarts of the monitor. Recovery and acknowledgement do not reset the cooldown or daily cap.
- The daily cap resets at midnight in the configured time zone. A clock moving backward does not grant extra alerts.
- Alerts are appended to the `alerts` array in `egress-data/pending-alerts.json`, so unread alerts are not overwritten. They remain there after recovery until acknowledged.

Example pending-alert file:

```json
{
  "schema_version": 1,
  "alerts": [
    {
      "id": "8f14e45f-ceea-467a-9b3e-4c1a2b3c4d5e",
      "created_at": "2026-01-01T12:05:00+00:00",
      "reason": "mismatch",
      "observed_ip": "192.0.2.20",
      "error": null,
      "allowlist": ["203.0.113.10"],
      "consecutive_bad": 3,
      "dry_run": false,
      "alert_only": true,
      "message": "Proxy exit check failed repeatedly. No services were restarted."
    }
  ]
}
```

Agents should acknowledge only the alert IDs they have handled, which preserves any newer alerts. Use the `ack` command rather than editing this file directly.

### Dry run

`dry-run` makes no network requests and uses disposable temporary state. It prints every check and the resulting pending alerts. The first simulated check starts at a fixed date, and each later check advances the fake clock by `interval_seconds` unless `wait_seconds` overrides it.

A scenario is a JSON list. Each entry is an IP address, `"ERROR"`, or an object such as `{"result": "192.0.2.20", "wait_seconds": 1800}`, where `wait_seconds` is the simulated delay before that check. See [`examples/scenario.json`](examples/scenario.json).

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The check succeeded, or the simulated, read, or acknowledgement command completed. |
| `1` | `once`, or the last check of `loop`, found a mismatch or an error, including when an alert was suppressed. |
| `2` | Invalid configuration or arguments, unreadable or corrupt local data, or a local I/O error. |

## Security & design notes

- **Proxy only:** every probe connects to the configured proxy. Environment proxy settings are ignored. If the proxy fails, the check counts as an error.
- **Limited requests:** HTTPS certificates are verified, redirects are rejected, and responses are limited to 4 KB.
- **No credentials:** URLs containing usernames or passwords are rejected. Authenticated proxies and SOCKS proxies are not supported.
- **Local files:** files are written atomically and protected by file locks. New data directories and files are accessible only to their owner (0700 and 0600). Alerts contain observed IP addresses, so keep the data directory private.
- **Corruption:** corrupt state stops the monitor with exit code 2 instead of silently resetting rate limits.
- **Crash behavior:** the alert file is saved before the state file. If the process stops between those writes, a later check may create a duplicate alert with a new ID.

## Authorship & license

Built with AI coding assistance. I defined the requirements, ran the tests, and reviewed the changes.

**Author:** AI Researcher & Founder at Globe Teck (Python: basic)  
**Repository:** https://github.com/globe-teck/egress-ip-watch  
**License:** MIT — `Copyright (c) 2026 Globe Teck`. See [LICENSE](LICENSE).
