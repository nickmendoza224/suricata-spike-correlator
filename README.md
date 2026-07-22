# Suricata Spike Correlator

Uses [Suricata](https://suricata.io/) (an open-source IDS/IPS) as the
detection engine on my home network, with custom rate-based rules and
a Python tool that turns raw alerts into readable "here's what that
device was doing" reports.

## Why this design

Suricata already does traffic inspection well — no reason to
reimplement packet parsing from scratch. What it *doesn't* do out of
the box is correlate a rate alert with "so what was this host actually
talking to." That's the piece I built.

- **`rules/custom-spike.rules`** — custom Suricata rules using the
  `threshold` keyword to detect abnormal DNS query rates, TLS
  connection rates, and TCP SYN rates from a single host.
- **`tools/eve_watcher.py`** — tails Suricata's `eve.json` event log.
  When a custom SPIKE rule fires, it looks back over the preceding
  60 seconds and reports every DNS name and TLS SNI hostname that host
  contacted, then saves a JSON report to `reports/`.
- **`tools/geo_enrich.py`** — tails the same `eve.json`, but instead of
  waiting for alerts it geolocates every public destination (MaxMind
  GeoLite2, fully offline) and aggregates them into
  `reports/globe_data.json` — arc/point data for a live traffic globe.

**Note on encryption:** this never decrypts HTTPS traffic — that's not
possible without the private session keys. The TLS SNI field (which
hostname a device is connecting to) is sent unencrypted during the TLS
handshake and is the only content-adjacent thing visible here, same as
any real network security monitor without a TLS-inspecting proxy.

## Setup (Raspberry Pi / any Debian-based box)

```bash
sudo apt update
sudo apt install suricata
```

Confirm it runs:
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -v
```

### Install the custom rule

```bash
sudo cp rules/custom-spike.rules /etc/suricata/rules/
```

Then edit `/etc/suricata/suricata.yaml`:
- add `custom-spike.rules` to the `rule-files` list
- set `HOME_NET` to your actual LAN range
- confirm `eve-log` outputs include `dns`, `tls` (with `extended: yes`
  so the `sni` field is logged), and `alert`

(See `rules/suricata-config-snippet.yaml` for the exact sections —
merge these into your existing config, don't overwrite it.)

Restart Suricata:
```bash
sudo systemctl restart suricata
sudo systemctl status suricata
```

### Run the correlator

```bash
cd tools
pip install -r ../requirements.txt
sudo python3 eve_watcher.py
```

(`sudo` is needed to read `/var/log/suricata/eve.json`, depending on
your file permissions — check with `ls -l /var/log/suricata/`.)

### Run the globe mapper (optional)

`tools/geo_enrich.py` needs the free GeoLite2-City database. Sign up at
https://www.maxmind.com/en/geolite2/signup, download
`GeoLite2-City.mmdb`, and drop it next to the script (or edit
`DB_PATH`). The `.mmdb` file is licensed per-user and gitignored —
don't commit it.

```bash
cd tools
pip install -r ../requirements.txt   # includes maxminddb
sudo python3 geo_enrich.py
```

It rewrites `reports/globe_data.json` every 10 seconds with
`{arcs, points, home}` for the globe frontend to poll. Set `HOME_LAT`
/ `HOME_LNG` in the script to your own location — that's where the
arcs originate.

### View the globe

`tools/globe.html` is the frontend — a single file, no build step.
Serve the `tools/` directory so the relative path to `reports/`
works, then open it in a browser:

```bash
cd tools
python3 -m http.server 8080
# from any machine on the LAN:
#   http://<pi-address>:8080/globe.html
```

It polls `globe_data.json` every 10 seconds and draws an animated arc
from home to each destination, colored and sized by traffic volume,
with a top-10 list overlaid. Hover any arc or point for hostname,
location, and event/device counts. (The globe library and Earth
textures load from a CDN, so the *viewing* browser needs internet —
the capture pipeline on the Pi stays fully offline.)

## Tuning

Rule thresholds live in `rules/custom-spike.rules` — the `count` and
`seconds` values in each `threshold:` line control sensitivity. Start
loose (fewer false positives) and tighten once you've watched normal
traffic for a few days.

Correlator lookback window and buffer size live in `tools/config.py`.

## Scope

This monitors traffic visible to this box on my own home network only.
Not intended for, and shouldn't be used on, networks you don't own or
don't have permission to monitor.
