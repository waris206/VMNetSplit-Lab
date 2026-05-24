# VMNetSplit Lab Comparison Report

- Generated UTC: `2026-05-24T12:10:00+00:00`
- Status: `pass`
- Appears successful: `True`
- Summary: Host and VM network separation appears successful.

## Checks

| Check | Host | VM | Different | Known |
| --- | --- | --- | --- | --- |
| public_ip | `198.51.100.10` | `203.0.113.25` | `True` | `True` |
| local_ip | `192.168.1.20` | `10.0.2.15` | `True` | `True` |
| default_gateway | `192.168.1.1` | `10.0.2.2` | `True` | `True` |
| dns_resolvers | `192.168.1.1` | `10.8.0.1` | `True` | `True` |

## Notes

- Public IP, local IP, gateway, and DNS resolvers differ between reports.
- This tool is educational and defensive. It does not prove anonymity or authorize policy violations.
