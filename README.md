> **Moved.** This project now lives in [`defense-stack/shadowpot`](https://github.com/Unskilled0ne/defense-stack/tree/main/shadowpot) with its full history. This repository is archived.

# shadowpot

Medium-interaction SSH honeypot. It lets attackers log in to an emulated
Ubuntu 22.04 shell, records every credential and command, safely downloads
whatever they try to fetch, and emits JSON events tagged with MITRE ATT&CK
techniques, ready for Wazuh.

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Latest run

`tests/simulate_attack.py` against a fresh instance: 7 logins with common
botnet credentials, then recon and a dropper command. That produced 23 events
in `logs/shadowpot.json` (7 `auth_success`, 8 `command_exec`, 8
`session_close`). One event looks like:

```json
{"timestamp": "...", "event_type": "command_exec", "session_id": "...",
 "source": {"ip": "...", "port": 51234, "country": "...", "city": "...", "org": "..."},
 "auth": {"username": "root", "password": "123456"},
 "command": "uname -a",
 "mitre": {"id": "T1082", "tactic": "Discovery", "technique": "System Information Discovery"}}
```

`pytest` runs 18 tests: the SSRF-safe downloader and its bypasses.

## What it records

| Event | ATT&CK | Trigger |
|---|---|---|
| login attempt | T1110.001 Password Guessing | any SSH auth |
| login success | T1078.003 Local Accounts | accepted credentials |
| system discovery | T1082 | `uname`, `uptime`, `/etc/os-release` |
| account discovery | T1087.001 | `whoami`, `id`, `cat /etc/passwd` |
| network discovery | T1016 | `ifconfig`, `ip a`, `netstat` |
| command | T1059.004 Unix Shell | anything else typed |
| download | T1105 Ingress Tool Transfer | `curl`, `wget`; the file is captured with SHA-256 and MD5 |

By default every password is accepted (`auth.accept_all`), so the attacker
gets a shell and you get their commands. Set it to `false` to accept only
`allowed_credentials`.

## Run it

```bash
git clone https://github.com/Unskilled0ne/shadowpot.git
cd shadowpot
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run.py                                   # SSH on 2222, dashboard on 8080
./run.py --ssh-port 22 --no-web            # sensor only
python3 tests/simulate_attack.py           # throw a scripted attack at it
```

The dashboard (`/`, with `/api/stats`, `/api/events`, `/api/payloads` and a
server-sent event stream at `/api/stream`) has no authentication and binds
`0.0.0.0` by default. On an internet-facing sensor, set `dashboard.host` to
`127.0.0.1` and reach it over SSH or a VPN.

GeoIP and ASN enrichment calls ip-api.com over plain HTTP, which sends every
attacker IP to a third party and is limited to 45 lookups a minute. Results are
cached for a day; turn it off with `threat_intel.enable_geoip: false`.

## Wazuh

`wazuh/shadowpot_rules.xml` has six rules (100300 to 100305): activity, auth
failure, successful login, command execution, dropper commands (level 12) and
a brute-force correlation (6 failures in 60 seconds).

1. Copy `wazuh/shadowpot_decoders.xml` into `/var/ossec/etc/decoders/` and
   `wazuh/shadowpot_rules.xml` into `/var/ossec/etc/rules/` on the manager.
2. On the honeypot host, add `wazuh/ossec.conf.snippet` to the agent's
   `ossec.conf`, pointing at `logs/shadowpot.json`.
3. Restart `wazuh-manager` and `wazuh-agent`.

## aegis-soar

`shadowpot/forwarder.py` sends brute-force bursts (5 attempts, then a
5-minute cooldown per IP) and payload captures to
[aegis-soar](https://github.com/Unskilled0ne/aegis-soar). Configure or disable
it under `integrations.soar`.

## Safe payload capture

Every URL an attacker types is fetched so the payload can be analysed, which makes the downloader a server-side request forgery target: `wget http://127.0.0.1:9095/event` from inside the honeypot would otherwise reach services that are only exposed on the lab network. `shadowpot/safefetch.py` closes that:

- The address check runs at connect time on the socket actually being dialled, so it also holds for redirects and DNS rebinding.
- Only globally routable unicast addresses are allowed. Loopback, RFC 1918, link-local and cloud metadata (`169.254.169.254`), CGNAT/Tailscale (`100.64.0.0/10`), IPv4-mapped IPv6 and numeric encodings such as `http://2130706433/` are refused.
- A name that resolves to both public and private addresses is refused outright.
- Environment proxies are ignored, redirects are capped at three, bodies at 10 MB, and captured files are written `0600` and never executable.

Refused fetches are logged with a `blocked` reason, which is itself a useful signal. `tests/test_safefetch.py` covers each bypass and runs in CI before the image is built.

## Supply chain

Images are published to `ghcr.io/unskilled0ne/shadowpot` with a BuildKit SBOM, SLSA provenance, a keyless cosign signature and a GitHub build attestation:

```bash
cosign verify ghcr.io/unskilled0ne/shadowpot:latest \
  --certificate-identity-regexp '^https://github.com/Unskilled0ne/shadowpot/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/unskilled0ne/shadowpot:latest --owner Unskilled0ne
```

## Layout

```
run.py                    launcher
config.yaml               ports, banner, auth policy, enrichment, integrations
shadowpot/server.py       Paramiko SSH listener
shadowpot/shell.py        emulated filesystem and commands
shadowpot/trap.py         download interception and hashing
shadowpot/safefetch.py    SSRF-safe fetcher
shadowpot/logger.py       JSON log and SQLite, ATT&CK tagging
shadowpot/threat_intel.py GeoIP and ASN lookup
shadowpot/forwarder.py    aegis-soar webhook client
shadowpot/dashboard.py    FastAPI dashboard and event stream
wazuh/                    decoders, rules, agent config snippet
tests/                    safefetch tests, attack simulator
```

## Author

Vasilis Tsiamouras · [LinkedIn](https://www.linkedin.com/in/vasilis-tsiamouras/)
