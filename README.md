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
pip install -r ../requirements.txt   # currently no third-party deps, stdlib only
sudo python3 eve_watcher.py
```

(`sudo` is needed to read `/var/log/suricata/eve.json`, depending on
your file permissions — check with `ls -l /var/log/suricata/`.)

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
