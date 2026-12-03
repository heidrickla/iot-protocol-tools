# IoT protocol tools

Small Python tools for finding out how an undocumented IoT device talks to its cloud, from LAN discovery and DNS and TLS interception to calling the cloud API it uses.

They were built while reverse-engineering a Culligan Smart HE water softener. The discovery and interception tools work on any device; the cloud API tools speak Culligan's API. The Home Assistant integration that came out of the work is [ha-culligan-azure](https://github.com/heidrickla/ha-culligan-azure).

## Demo

`tlsprobe.py` impersonates a hostname and reports whether a connecting client completes the TLS handshake, and which name it asked for in the SNI. Its self-test connects to itself:

```text
$ python tlsprobe.py --host device.example.com --port 8443 --self-test
[22:28:35] listening on 0.0.0.0:8443
[22:28:37] TCP connect from 127.0.0.1:42934
[22:28:37]   SNI from 127.0.0.1: device.example.com
[22:28:37]   *** HANDSHAKE COMPLETED *** TLSv1.3 / TLS_AES_256_GCM_SHA384
[22:28:37]   -> device does NOT validate certificates. Impersonation is viable.
[22:28:37]   received 55 bytes — looks like: HTTP request
[22:28:38] self-test client finished
^C
=== verdict ===
  accepted  127.0.0.1       sni=device.example.com  TLSv1.3

  1 handshake(s) completed -> impersonation VIABLE.
```

A device that validates certificates shows `rejected` with its SNI instead. The SNI is sent before the client checks the certificate, so the hostname it wants is learned either way.

## Install

```bash
git clone https://github.com/heidrickla/iot-protocol-tools && cd iot-protocol-tools
```

## Example

List the device commands `send_command.py` knows, with no account or network access:

```text
$ python send_command.py --list
known commands (default params shown):

  telemetry.get            {}
  salt.set                 {"level": 50}
                           ! changes the reported salt level
  ...
```

## Requirements

| Tool | Needs |
|---|---|
| All | Python 3.10 or newer on Linux or Windows |
| `tlsprobe.py` | `cryptography` (`pip install cryptography`) or the `openssl` CLI |
| `mitm/culligan_addon.py` | mitmproxy 11 or newer |
| `test_api_client.py` | `aiohttp` and an [ha-culligan-azure](https://github.com/heidrickla/ha-culligan-azure) checkout beside this one, or its path in `CULLIGAN_AZURE` |
| Cloud API tools | A Culligan Connect account that owns the device |

Every other tool uses the standard library only.

## Tools

### Discovery and interception (any device)

| Tool | Does |
|---|---|
| `recon.py` | Sweeps the local subnet, flags hosts with an Espressif OUI and probes them for an Ayla-style local HTTP API (`/status.json`) |
| `parse_capture.py` | Lists DNS query names and TLS SNI from a `tcpdump` pcap (Ethernet, Linux cooked or raw) |
| `dnsproxy.py` | Logging DNS forwarder; observe-only unless `--hijack name=ip` answers chosen names with your address |
| `tlsprobe.py` | TLS listener that logs the SNI and reports whether the client completed the handshake |
| `mitm/culligan_addon.py` | mitmproxy addon that logs app traffic to JSONL, writes a redacted endpoint inventory and flags any request to a private address; setup in [mitm/README.md](mitm/README.md) |
| `watch_commands.py` | Reports each new `device/command` verb as it appears in the mitmproxy capture |

### Culligan cloud API

Each reads the account password with `getpass` and sends it only to `https://uniapi.culliganiot.com`. Tools that change the device do nothing without `--apply`.

| Tool | Does |
|---|---|
| `send_command.py` | Sends a device command from the app's command set; `--list` shows them |
| `set_device_time.py` | Sets the controller clock, which the app has no screen for |
| `capacity_probe.py` | Reads a GBX controller's capacity settings and tells a timeclock override from a unit with no working capacity |
| `set_capacity.py` | Writes the working capacity (`total_capacity_volume_tank_1`) and saves every datapoint first |
| `diff_capture.py` | Compares a datapoint capture saved by `set_capacity.py` with the device's current state |
| `test_api_client.py` | Exercises ha-culligan-azure's API client against the live API, read-only unless `--write-test` |

## Troubleshooting

| Symptom | Fix |
|---|---|
| `PermissionError: [Errno 13] Permission denied` from `tlsprobe.py` or `dnsproxy.py` on Linux | Ports 443 and 53 need root there: run with `sudo`, or use `--port 8443` (`tlsprobe.py`) or `--port 5353` (`dnsproxy.py`) and redirect to it |
| `tlsprobe.py` exits with "neither `cryptography` nor the openssl CLI is available" | `pip install cryptography` |
| `ModuleNotFoundError: No module named 'api'` from `test_api_client.py` | Clone ha-culligan-azure beside this checkout, or set `CULLIGAN_AZURE` to its path |

## Field notes

| Lesson | Detail |
|---|---|
| A zero reading often means the instrument is not looking | A display filter that dropped falsy values, a lifetime counter read as a current one, a shadowed firewall rule and a cached DNS answer each read as "nothing there"; a control or cross-check caught each |
| Check what already logs before building a probe | The network gateway had been logging the device's cloud hostname all along |
| Single-connection devices hang a second client | Contention looks like a crashed device; close every other client first |
| `expiresIn` can overstate a token's life | One API advertised 3600 seconds and rejected the token after about 27 minutes; re-authenticate on 401 |

## Scope

These tools are for hardware you own, on a network you control, with credentials for your own account. `dnsproxy.py` observes unless told to hijack, and the tools that change a device only print what they would send until given `--apply`. Captures, credentials, keys and vendor binaries stay out of the repository; the `.gitignore` covers everything the tools write.

## Development and license

Issues and pull requests are welcome; see [docs/development.md](docs/development.md) for the rules and checks. Licensed under GPL-3.0, see [LICENSE](LICENSE).
