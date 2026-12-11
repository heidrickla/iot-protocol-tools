# Development

Issues and pull requests are welcome at [github.com/heidrickla/iot-protocol-tools](https://github.com/heidrickla/iot-protocol-tools).

## Rules for a change

| Rule | Detail |
|---|---|
| Standard library first | A new dependency needs a reason in the tool's docstring, and the README's requirements table names it |
| Safe by default | A tool that changes a device prints what it would send unless given `--apply`; an interceptor observes unless told otherwise |
| Secrets stay local | Passwords come from `getpass` and are never written; capture output, certificates and keys are gitignored |
| Placeholders | Example addresses come from the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and example hostnames from `example.com` |
| Commits | [Conventional Commits](https://www.conventionalcommits.org/), for example `fix(recon): read the ARP cache on Linux` |

## Checks

Both must pass before a change lands; `gates.toml` holds the same commands.

```bash
ruff check .
for f in capacity_probe diff_capture dnsproxy parse_capture recon send_command set_capacity set_device_time tlsprobe watch_commands; do python3 -I "$f.py" --help >/dev/null || echo "$f failed"; done
```

For a parser-only check, run `python3 -I parse_capture.py --help` and pass a local synthetic classic pcap file to `parse_capture.py`. The parser reads local files only.
