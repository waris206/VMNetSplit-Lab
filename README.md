# VMNetSplit Lab

VMNetSplit Lab is a small defensive networking portfolio project for checking whether a host machine and a virtual machine appear to have separate network identities.

It is intended for legitimate lab, privacy testing, troubleshooting, and network administration on systems you own or are authorized to manage. Do not use this project for abuse, ban evasion, spam, violating platform rules, unauthorized access, or any illegal activity.

## Features

- Python 3.10+ CLI with no third-party runtime dependencies.
- Collects local IP address, default gateway, DNS resolvers, public IP, and basic interface details.
- Writes Markdown and JSON reports.
- Compares host and VM reports for public IP, local IP, gateway, and DNS differences.
- Includes setup and troubleshooting notes for VirtualBox, VMware, NAT, bridged networking, VPN placement, and DNS leaks.

## Quick Start

Run a check on the host:

```powershell
python vmnetsplit.py check --label host
```

Run a check inside the VM:

```powershell
python vmnetsplit.py check --label vm
```

Compare the JSON reports:

```powershell
python vmnetsplit.py compare reports\vmnetsplit_host_YYYYMMDDTHHMMSSZ.json reports\vmnetsplit_vm_YYYYMMDDTHHMMSSZ.json
```

Try the included sample reports:

```powershell
python vmnetsplit.py compare sample_reports\host_report.json sample_reports\vm_report.json
```

Use a custom public IP endpoint:

```powershell
python vmnetsplit.py check --ip-endpoint https://api.ipify.org?format=json
```

You can also set:

```powershell
$env:VMNETSPLIT_IP_ENDPOINT = "https://api.ipify.org?format=json"
```

## Screenshots

CLI check placeholder:

![CLI check screenshot placeholder](docs/images/check-placeholder.svg)

Comparison report placeholder:

![Comparison screenshot placeholder](docs/images/compare-placeholder.svg)

## Interpreting Comparison Results

- `pass`: public IP, local IP, gateway, and DNS resolvers differ.
- `review`: public IP and local IP differ, but gateway or DNS needs review.
- `fail`: public IP or local IP matches between host and VM.
- `unknown`: required report values were missing.

This tool provides practical indicators, not a guarantee of anonymity or policy compliance.

## Documentation

- [Network Modes](docs/network-modes.md)
- [Different Local IP](docs/different-local-ip.md)
- [Different Public IP with VPN Inside VM](docs/vpn-inside-vm.md)
- [DNS Leak Troubleshooting](docs/dns-leak-troubleshooting.md)
- [VirtualBox Setup Notes](docs/virtualbox-setup.md)
- [VMware Setup Notes](docs/vmware-setup.md)
- [Safe Use Disclaimer](docs/safe-use.md)

## Tests

```powershell
python -m unittest discover -s tests
```

## Project Structure

```text
VMNetSplit Lab/
├── vmnetsplit.py
├── tests/
├── docs/
├── sample_reports/
└── README.md
```
