#!/usr/bin/env python3
"""
eve_watcher.py

Tails Suricata's eve.json log. When one of our custom SPIKE rules
fires (see rules/custom-spike.rules), this looks back over the
preceding window and reports which DNS names and TLS/HTTPS hostnames
the triggering host was contacting — turning a bare "rate exceeded"
alert into a readable "here's what that device was doing" report.

Run this on the same box as Suricata (the Raspberry Pi).
"""

import json
import time
import os
import datetime
from collections import deque, defaultdict

import config

# Rolling buffer of recent dns/tls events, keyed by source IP, so we
# can look back after an alert fires without re-reading the whole file.
RECENT_EVENTS = defaultdict(lambda: deque(maxlen=config.EVENT_BUFFER_SIZE))


def follow(filepath):
    """Generator that yields new lines appended to a growing file,
    like `tail -f`."""
    with open(filepath, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(config.POLL_INTERVAL)
                continue
            yield line


def parse_timestamp(ts_str):
    # Suricata timestamps look like "2026-07-08T14:32:01.123456+0000"
    return datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def record_event(event):
    etype = event.get("event_type")
    src_ip = event.get("src_ip")
    if not src_ip:
        return

    if etype == "dns" and event.get("dns", {}).get("type") == "query":
        RECENT_EVENTS[src_ip].append({
            "time": event["timestamp"],
            "kind": "dns",
            "value": event["dns"].get("rrname", "?"),
        })

    elif etype == "tls":
        sni = event.get("tls", {}).get("sni")
        if sni:
            RECENT_EVENTS[src_ip].append({
                "time": event["timestamp"],
                "kind": "tls_sni",
                "value": sni,
            })


def handle_alert(event):
    src_ip = event.get("src_ip")
    msg = event.get("alert", {}).get("signature", "unknown alert")
    alert_time = parse_timestamp(event["timestamp"])
    window_start = alert_time - datetime.timedelta(seconds=config.LOOKBACK_SECONDS)

    print(f"\n{'=' * 60}")
    print(f"[ALERT] {msg}")
    print(f"  source: {src_ip}   time: {event['timestamp']}")
    print(f"{'=' * 60}")

    dns_hits, tls_hits = [], []
    for ev in RECENT_EVENTS.get(src_ip, []):
        ev_time = parse_timestamp(ev["time"])
        if ev_time < window_start:
            continue
        if ev["kind"] == "dns":
            dns_hits.append(ev["value"])
        elif ev["kind"] == "tls_sni":
            tls_hits.append(ev["value"])

    if dns_hits:
        print(f"\n  DNS lookups in the {config.LOOKBACK_SECONDS}s before the alert:")
        for name in sorted(set(dns_hits)):
            print(f"    - {name}")

    if tls_hits:
        print(f"\n  HTTPS hostnames contacted (via TLS SNI, unencrypted metadata):")
        for host in sorted(set(tls_hits)):
            print(f"    - {host}")

    if not dns_hits and not tls_hits:
        print("\n  No correlated DNS/TLS activity found in the lookback window.")
        print("  (Try increasing LOOKBACK_SECONDS or EVENT_BUFFER_SIZE in config.py)")

    save_report(event, dns_hits, tls_hits)


def save_report(alert_event, dns_hits, tls_hits):
    os.makedirs(config.REPORTS_DIR, exist_ok=True)
    ts = parse_timestamp(alert_event["timestamp"]).strftime("%Y%m%d_%H%M%S")
    path = os.path.join(config.REPORTS_DIR, f"spike_{ts}.json")
    report = {
        "alert": alert_event.get("alert", {}).get("signature"),
        "src_ip": alert_event.get("src_ip"),
        "timestamp": alert_event["timestamp"],
        "dns_lookups": sorted(set(dns_hits)),
        "tls_hostnames": sorted(set(tls_hits)),
    }
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n  Saved report -> {path}")


def main():
    print(f"[*] Watching {config.EVE_LOG_PATH} for spike alerts...")
    for line in follow(config.EVE_LOG_PATH):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        record_event(event)

        if event.get("event_type") == "alert" and event.get("alert", {}).get("signature", "").startswith("SPIKE"):
            handle_alert(event)


if __name__ == "__main__":
    main()
