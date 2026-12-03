# Culligan traffic interception rig

`culligan_addon.py` is a mitmproxy addon for capturing the Culligan Connect app's traffic. It needs mitmproxy 11 or newer (`pip install mitmproxy`). mitmproxy writes its CA to `mitm/conf/` on the first run; that folder is gitignored.

| Track | Target | Answers |
|---|---|---|
| 1 | The phone app | What the cloud API looks like, and whether the app ever talks locally |
| 2 | The softener itself | Whether the device accepts a certificate it should not, which decides if its own traffic can be read |

## Track 1: intercept the Culligan Connect app

### Start the proxy

From the repository root:

```bash
mitmdump -s mitm/culligan_addon.py --set confdir=mitm/conf
```

Listens on `:8080`. Output goes to `mitm/capture/`:

| File | Holds |
|---|---|
| `flows.jsonl` | Raw capture with live auth tokens; treat it as a password file |
| `api-summary.md` | Deduplicated endpoint inventory, redacted |
| `LOCAL-HITS.txt` | Written only if the app talks to a private address, redacted |

The reports are rewritten as flows arrive, so stopping with Ctrl+C loses nothing.

### Getting the phone to trust the proxy

Android 7 and later ignore user-installed CAs for app traffic unless the app opts in, and an app may pin certificates. Try these in order.

Option A, plain proxy and user CA:

1. Allow inbound TCP 8080 through the host firewall.
2. On the phone: Wi-Fi, modify network, manual proxy, the host's LAN address, port 8080.
3. Browse to `http://mitm.it` on the phone and install the Android certificate.
4. Open Culligan Connect.

Flows in `api-summary.md` mean it worked. Connection errors in the app mean it rejects the user CA; go to B.

Option B, WireGuard mode, which also carries non-HTTP traffic:

```bash
mitmdump --mode wireguard -s mitm/culligan_addon.py --set confdir=mitm/conf
```

Scan the printed QR code with the WireGuard app and connect. All phone traffic then routes through the host, including MQTT or raw TCP. The CA must still be installed for TLS.

Option C, an Android emulator with the CA in the system store. Create an AVD with:

- API level 30 to 33 (from 34 the system certificates live in an APEX container and the remount below stops working)
- a "Google APIs" image, since "Google Play" images refuse `adb root`

```bash
emulator -avd <name> -writable-system -http-proxy 127.0.0.1:8080
adb root && adb remount
openssl x509 -inform PEM -subject_hash_old -in mitm/conf/mitmproxy-ca-cert.pem
adb push mitm/conf/mitmproxy-ca-cert.pem /system/etc/security/cacerts/<hash>.0
adb shell chmod 644 /system/etc/security/cacerts/<hash>.0
adb reboot
```

`<hash>` is the eight hex digits on the first line of the `openssl` output. Sideload the Culligan Connect APK and run it. If it still fails, the app pins certificates: run the APK through `apk-mitm`, or attach Frida with a pinning-bypass script.

### What to look for

| Sign | Means |
|---|---|
| Any entry in `LOCAL-HITS.txt` | The app reached the softener directly, so local control exists |
| Base host `uniapi.culliganiot.com` | The newer proprietary backend |
| Base host `*.aylanetworks.com` | The older Ayla stack |
| The calls fired by toggling bypass or starting a regeneration | The write API, the source of the commands in `send_command.py` |

## Track 2: intercept the softener itself

1. Point the softener's cloud hostname at the host with `dnsproxy.py --hijack`, or a DNS override on the router.
2. Run `tlsprobe.py --host <that hostname>` on port 443.
3. A completed handshake means the device does not validate certificates and mitmproxy in transparent mode can read its traffic; a rejected one means it does, and the SNI still names the endpoint.

## MQTT

If the app or device uses MQTT on port 8883, the HTTP proxy modes do not decode it. WireGuard or transparent mode still captures the TCP stream as raw bytes.
