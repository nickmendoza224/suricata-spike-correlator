#!/usr/bin/env python3
"""
eve_watcher.py

Tails Suricata's eve.json log. When one of our custom SPIKE rules
fires, this looks back over the preceding window and reports which
DNS names and TLS/HTTPS hostnames the triggering host was contacting.

Reports are saved locally to reports/ (always) and, if a Neon
connection is configured, also written to Postgres.
"""

import json
import time
import os
import datetime
from collections import deque, defaultdict

import config
import db

RECENT_EVENTS = defaultdict(lambda: deque(maxlen=config.EVENT_BUFFER_SIZE))


def follow(filepath):
    with open(filepath, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(config.POLL_INTERVAL)
                continue
            yield line


def parse_timestamp(ts_str):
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

    dns_hits = sorted(set(dns_hits))
    tls_hits = sorted(set(tls_hits))

    if dns_hits:
        print(f"\n  DNS lookups in the {config.LOOKBACK_SECONDS}s before the alert:")
        for name in dns_hits:
            print(f"    - {name}")

    if tls_hits:
        print(f"\n  HTTPS hostnames contacted (via TLS SNI, unencrypted metadata):")
        for host in tls_hits:
            print(f"    - {host}")

    if not dns_hits and not tls_hits:
        print("\n  No correlated DNS/TLS activity found in the lookback window.")

    save_report_local(event, dns_hits, tls_hits)
    db.save_report(event["timestamp"], src_ip, msg, dns_hits, tls_hits)


def save_report_local(alert_event, dns_hits, tls_hits):
    os.makedirs(config.REPORTS_DIR, exist_ok=True)
    ts = parse_timestamp(alert_event["timestamp"]).strftime("%Y%m%d_%H%M%S")
    path = os.path.join(config.REPORTS_DIR, f"spike_{ts}.json")
    report = {
        "alert": alert_event.get("alert", {}).get("signature"),
        "src_ip": alert_event.get("src_ip"),
        "timestamp": alert_event["timestamp"],
        "dns_lookups": dns_hits,
        "tls_hostnames": tls_hits,
    }
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n  Saved report -> {path}")


def main():
    print(f"[*] Watching {config.EVE_LOG_PATH} for spike alerts...")
    if db.DATABASE_URL:
        print("[*] Neon logging enabled")
    else:
        print("[*] Neon logging disabled (no NEON_DATABASE_URL set)")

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
