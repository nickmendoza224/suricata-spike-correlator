#!/usr/bin/env python3
"""
geo_enrich.py -- turn Suricata's eve.json into globe-ready traffic data.

Companion to eve_watcher.py. Where the correlator answers "what was this
device talking to when it spiked," this answers "where on Earth is all my
traffic going, right now."

Pipeline:
    eve.json (dns / tls / flow events)
        -> extract destination IPs + hostnames per source device
        -> GeoIP lookup (MaxMind GeoLite2, local .mmdb file, no API calls)
        -> aggregate into arcs: {device -> destination} with counts
        -> write reports/globe_data.json every FLUSH_SECONDS

The globe frontend (globe.html) just polls that JSON file.

Dependency note: this is the one place the project needs a third-party
package. GeoLite2 databases are a binary format; `maxminddb` is the
minimal official reader (pure-Python fallback, no compiled deps):

    pip install maxminddb

You also need the free GeoLite2-City database from MaxMind
(https://www.maxmind.com/en/geolite2/signup) -- download
GeoLite2-City.mmdb and point DB_PATH at it.
"""

# X | None annotations need this on Python 3.9 (Pi OS Bullseye).
from __future__ import annotations

import json
import ipaddress
import time
from collections import defaultdict
from pathlib import Path

import maxminddb

# ---------------------------------------------------------------- config ---

EVE_PATH = Path("/var/log/suricata/eve.json")
DB_PATH = Path("GeoLite2-City.mmdb")
OUT_PATH = Path("reports/globe_data.json")

# Your home location -- the origin point every arc launches from.
HOME_LAT, HOME_LNG = 36.33, -119.29        # Visalia-ish; set your own
HOME_LABEL = "home"

FLUSH_SECONDS = 10          # how often to rewrite globe_data.json
MAX_DESTINATIONS = 500      # cap so the globe (and the file) stays sane

# ------------------------------------------------------------- geo cache ---


class GeoCache:
    """Wraps the MaxMind reader with a dict cache.

    A home network hits the same CDN edge IPs constantly; without a cache
    you'd re-read the mmdb thousands of times for the same answer.
    """

    def __init__(self, db_path: Path):
        self.reader = maxminddb.open_database(str(db_path))
        self.cache: dict[str, dict | None] = {}

    def lookup(self, ip: str) -> dict | None:
        if ip in self.cache:
            return self.cache[ip]

        result = None
        try:
            rec = self.reader.get(ip)
            if rec and "location" in rec:
                loc = rec["location"]
                result = {
                    "lat": loc.get("latitude"),
                    "lng": loc.get("longitude"),
                    "country": rec.get("country", {})
                              .get("names", {}).get("en", "?"),
                    "city": rec.get("city", {})
                           .get("names", {}).get("en", ""),
                }
        except (ValueError, KeyError):
            pass

        self.cache[ip] = result
        return result


def is_public(ip: str) -> bool:
    """Skip LAN chatter -- only public destinations belong on the globe."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_multicast
                or addr.is_link_local or addr.is_reserved)


# ----------------------------------------------------------- aggregation ---


class TrafficMap:
    """Aggregates events into per-destination stats keyed by dest IP."""

    def __init__(self, geo: GeoCache):
        self.geo = geo
        # dest_ip -> {"count": n, "hostnames": set, "devices": set, geo...}
        self.dests: dict[str, dict] = defaultdict(
            lambda: {"count": 0, "hostnames": set(), "devices": set()}
        )

    def add_event(self, ev: dict) -> None:
        """Two visibility modes feed the same map:

        1. DNS answers (network-wide). This box is the DNS server, so it
           sees every device's lookups even though it never sees their
           actual connections. When a lookup resolves, the returned
           A/AAAA addresses are where that device is *about* to connect
           -- we map those. The "device" is the DNS client.
        2. TLS / flow events (this box's own traffic only, until the
           network gets a mirror port or this box becomes the gateway).
        """
        etype = ev.get("event_type")

        if etype == "dns":
            dns = ev.get("dns", {})
            if dns.get("type") != "answer":
                return
            hostname = dns.get("rrname", "")
            # In an answer event the DNS *client* (the LAN device that
            # asked) is dest_ip: resolver -> device.
            device = ev.get("dest_ip", "")

            resolved: list[str] = []
            # eve v2 format: answers is a list of records
            for ans in dns.get("answers", []):
                if ans.get("rrtype") in ("A", "AAAA"):
                    resolved.append(ans.get("rdata", ""))
            # grouped format (if enabled in suricata.yaml)
            grouped = dns.get("grouped", {})
            resolved += grouped.get("A", []) + grouped.get("AAAA", [])

            for ip in resolved:
                if not is_public(ip):
                    continue
                d = self.dests[ip]
                d["count"] += 1
                d["devices"].add(device)
                if hostname:
                    d["hostnames"].add(hostname)
            return

        if etype in ("tls", "flow"):
            dest_ip = ev.get("dest_ip", "")
            if not is_public(dest_ip):
                return
            d = self.dests[dest_ip]
            d["count"] += 1
            d["devices"].add(ev.get("src_ip", ""))
            if etype == "tls":
                sni = ev.get("tls", {}).get("sni", "")
                if sni:
                    d["hostnames"].add(sni)

    def snapshot(self) -> dict:
        """Produce the JSON structure globe.html consumes."""
        arcs, points = [], []

        top = sorted(self.dests.items(),
                     key=lambda kv: kv[1]["count"],
                     reverse=True)[:MAX_DESTINATIONS]

        for ip, d in top:
            geo = self.geo.lookup(ip)
            if not geo or geo["lat"] is None:
                continue
            label = next(iter(d["hostnames"]), ip)
            arcs.append({
                "startLat": HOME_LAT, "startLng": HOME_LNG,
                "endLat": geo["lat"], "endLng": geo["lng"],
                "count": d["count"],
                "label": label,
                "city": geo["city"],
                "country": geo["country"],
                "devices": len(d["devices"]),
            })
            points.append({
                "lat": geo["lat"], "lng": geo["lng"],
                "count": d["count"], "label": label,
                "place": ", ".join(p for p in (geo["city"],
                                               geo["country"]) if p),
            })

        return {
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "home": {"lat": HOME_LAT, "lng": HOME_LNG,
                     "label": HOME_LABEL},
            "arcs": arcs,
            "points": points,
        }


# ------------------------------------------------------------- main loop ---


def follow(path: Path):
    """Generator that tails a file, yielding new lines as they appear.

    Same pattern as eve_watcher.py -- seek to end, then poll.
    """
    with open(path, "r") as f:
        f.seek(0, 2)  # jump to EOF; only watch new traffic
        while True:
            line = f.readline()
            if line:
                yield line
            else:
                time.sleep(0.25)


def main():
    geo = GeoCache(DB_PATH)
    traffic = TrafficMap(geo)
    OUT_PATH.parent.mkdir(exist_ok=True)

    last_flush = time.monotonic()
    print(f"[geo_enrich] tailing {EVE_PATH}, writing {OUT_PATH} "
          f"every {FLUSH_SECONDS}s")

    for line in follow(EVE_PATH):
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        traffic.add_event(ev)

        now = time.monotonic()
        if now - last_flush >= FLUSH_SECONDS:
            snap = traffic.snapshot()
            tmp = OUT_PATH.with_suffix(".tmp")
            tmp.write_text(json.dumps(snap))
            tmp.replace(OUT_PATH)  # atomic swap; globe never reads a half-file
            last_flush = now
            print(f"[geo_enrich] {len(snap['arcs'])} destinations mapped")


if __name__ == "__main__":
    main()
