#!/usr/bin/env python3
"""VMNetSplit Lab: defensive host/VM network separation checks."""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


DEFAULT_PUBLIC_IP_ENDPOINT = "https://api.ipify.org?format=json"


def run_command(command: list[str], timeout: int = 5) -> str:
    """Run a local diagnostic command and return stdout, or an empty string."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            check=False,
            text=True,
            timeout=timeout,
        )
    except (FileNotFoundError, subprocess.SubprocessError, OSError):
        return ""
    return result.stdout.strip()


def get_local_ip() -> str | None:
    """Detect the local IPv4 used for outbound traffic without sending data."""
    targets = [("8.8.8.8", 80), ("1.1.1.1", 80)]
    for target in targets:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(target)
                local_ip = sock.getsockname()[0]
                if local_ip and not local_ip.startswith("127."):
                    return local_ip
        except OSError:
            continue

    try:
        hostname = socket.gethostname()
        for candidate in socket.gethostbyname_ex(hostname)[2]:
            if candidate and not candidate.startswith("127."):
                return candidate
    except OSError:
        return None
    return None


def get_default_gateway() -> str | None:
    system = platform.system().lower()
    if system == "windows":
        output = run_command(["route", "print", "-4"])
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                if _is_ip(parts[2]):
                    return parts[2]
        return None

    if system == "darwin":
        output = run_command(["route", "-n", "get", "default"])
        match = re.search(r"gateway:\s*(\S+)", output)
        return match.group(1) if match else None

    output = run_command(["ip", "route", "show", "default"])
    match = re.search(r"default\s+via\s+(\S+)", output)
    if match:
        return match.group(1)

    output = run_command(["route", "-n"])
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in {"0.0.0.0", "default"} and _is_ip(parts[1]):
            return parts[1]
    return None


def get_dns_resolvers() -> list[str]:
    system = platform.system().lower()
    if system == "windows":
        return _parse_windows_dns(run_command(["ipconfig", "/all"]))

    resolv_conf = Path("/etc/resolv.conf")
    if resolv_conf.exists():
        resolvers: list[str] = []
        try:
            for line in resolv_conf.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) > 1:
                        resolvers.append(parts[1])
        except OSError:
            return []
        return _unique(resolvers)
    return []


def get_public_ip(endpoint: str, timeout: int) -> dict[str, Any]:
    request = urllib.request.Request(endpoint, headers={"User-Agent": "VMNetSplit-Lab/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(4096).decode("utf-8", errors="replace").strip()
            content_type = response.headers.get("Content-Type", "")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"ip": None, "endpoint": endpoint, "error": str(exc)}

    parsed_ip = _extract_ip_from_response(body, content_type)
    return {"ip": parsed_ip, "endpoint": endpoint, "error": None}


def get_interface_info() -> list[dict[str, Any]]:
    system = platform.system().lower()
    if system == "windows":
        return _parse_windows_interfaces(run_command(["ipconfig", "/all"]))

    ip_json = run_command(["ip", "-j", "addr", "show"])
    if ip_json:
        try:
            records = json.loads(ip_json)
        except json.JSONDecodeError:
            records = []
        interfaces = []
        for record in records:
            ipv4 = [
                item.get("local")
                for item in record.get("addr_info", [])
                if item.get("family") == "inet" and item.get("local")
            ]
            interfaces.append(
                {
                    "name": record.get("ifname"),
                    "status": record.get("operstate"),
                    "mac": record.get("address"),
                    "ipv4": ipv4,
                }
            )
        return interfaces

    return _parse_ifconfig(run_command(["ifconfig"]))


def build_check_report(endpoint: str, timeout: int, label: str | None = None) -> dict[str, Any]:
    public_ip = get_public_ip(endpoint, timeout)
    return {
        "schema": "vmnetsplit.report.v1",
        "label": label,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "system": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "hostname": socket.gethostname(),
        },
        "network": {
            "local_ip": get_local_ip(),
            "default_gateway": get_default_gateway(),
            "dns_resolvers": get_dns_resolvers(),
            "public_ip": public_ip.get("ip"),
            "public_ip_endpoint": public_ip.get("endpoint"),
            "public_ip_error": public_ip.get("error"),
            "interfaces": get_interface_info(),
        },
        "safe_use": {
            "authorized_systems_only": True,
            "disallowed_uses": [
                "abuse",
                "ban evasion",
                "spam",
                "violating platform rules",
                "unauthorized access",
            ],
        },
    }


def compare_reports(host_report: dict[str, Any], vm_report: dict[str, Any]) -> dict[str, Any]:
    host_network = host_report.get("network", {})
    vm_network = vm_report.get("network", {})

    checks = {
        "public_ip": _compare_value(host_network.get("public_ip"), vm_network.get("public_ip")),
        "local_ip": _compare_value(host_network.get("local_ip"), vm_network.get("local_ip")),
        "default_gateway": _compare_value(
            host_network.get("default_gateway"), vm_network.get("default_gateway")
        ),
        "dns_resolvers": _compare_sequence(
            host_network.get("dns_resolvers", []), vm_network.get("dns_resolvers", [])
        ),
    }

    failed_required = [
        name
        for name in ("public_ip", "local_ip")
        if checks[name]["known"] and not checks[name]["different"]
    ]
    unknown_required = [name for name in ("public_ip", "local_ip") if not checks[name]["known"]]
    review_items = [
        name
        for name in ("default_gateway", "dns_resolvers")
        if checks[name]["known"] and not checks[name]["different"]
    ]
    unknown_review = [
        name for name in ("default_gateway", "dns_resolvers") if not checks[name]["known"]
    ]

    if failed_required:
        status = "fail"
        appears_successful = False
        summary = "Network separation does not appear successful."
    elif unknown_required:
        status = "unknown"
        appears_successful = False
        summary = "Network separation could not be confirmed because required data is missing."
    elif review_items or unknown_review:
        status = "review"
        appears_successful = False
        summary = "Host and VM differ on required identifiers, but review the noted items."
    else:
        status = "pass"
        appears_successful = True
        summary = "Host and VM network separation appears successful."

    return {
        "schema": "vmnetsplit.comparison.v1",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": status,
        "appears_successful": appears_successful,
        "summary": summary,
        "checks": checks,
        "notes": _comparison_notes(failed_required, unknown_required, review_items, unknown_review),
    }


def write_reports(report: dict[str, Any], output_dir: Path, basename: str) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{basename}.json"
    markdown_path = output_dir / f"{basename}.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown_path.write_text(render_markdown_report(report), encoding="utf-8")
    return json_path, markdown_path


def render_markdown_report(report: dict[str, Any]) -> str:
    if report.get("schema") == "vmnetsplit.comparison.v1":
        return render_comparison_markdown(report)
    return render_check_markdown(report)


def render_check_markdown(report: dict[str, Any]) -> str:
    network = report.get("network", {})
    label = report.get("label") or "Network Check"
    lines = [
        f"# VMNetSplit Lab Report: {label}",
        "",
        f"- Generated UTC: `{report.get('generated_at_utc')}`",
        f"- Hostname: `{report.get('system', {}).get('hostname')}`",
        f"- Platform: `{report.get('system', {}).get('platform')}`",
        "",
        "## Summary",
        "",
        f"- Local IP: `{network.get('local_ip') or 'unavailable'}`",
        f"- Default gateway: `{network.get('default_gateway') or 'unavailable'}`",
        f"- DNS resolvers: `{', '.join(network.get('dns_resolvers') or []) or 'unavailable'}`",
        f"- Public IP: `{network.get('public_ip') or 'unavailable'}`",
        f"- Public IP endpoint: `{network.get('public_ip_endpoint')}`",
        "",
        "## Interfaces",
        "",
    ]

    interfaces = network.get("interfaces") or []
    if not interfaces:
        lines.append("- Interface information unavailable.")
    else:
        for item in interfaces:
            ipv4 = ", ".join(item.get("ipv4") or []) or "no IPv4 detected"
            lines.append(
                f"- `{item.get('name') or 'unknown'}`: IPv4 `{ipv4}`, "
                f"MAC `{item.get('mac') or 'unavailable'}`, status `{item.get('status') or 'unknown'}`"
            )

    lines.extend(
        [
            "",
            "## Safe Use",
            "",
            "Use this report only on systems and networks you own or are authorized to administer. "
            "Do not use it for abuse, ban evasion, spam, violating platform rules, or unauthorized access.",
            "",
        ]
    )
    return "\n".join(lines)


def render_comparison_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# VMNetSplit Lab Comparison Report",
        "",
        f"- Generated UTC: `{report.get('generated_at_utc')}`",
        f"- Status: `{report.get('status')}`",
        f"- Appears successful: `{report.get('appears_successful')}`",
        f"- Summary: {report.get('summary')}",
        "",
        "## Checks",
        "",
        "| Check | Host | VM | Different | Known |",
        "| --- | --- | --- | --- | --- |",
    ]
    for name, check in report.get("checks", {}).items():
        lines.append(
            f"| {name} | `{_display_value(check.get('host'))}` | "
            f"`{_display_value(check.get('vm'))}` | `{check.get('different')}` | "
            f"`{check.get('known')}` |"
        )

    lines.extend(["", "## Notes", ""])
    notes = report.get("notes") or ["No notes."]
    lines.extend(f"- {note}" for note in notes)
    lines.append("")
    return "\n".join(lines)


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _compare_value(host_value: Any, vm_value: Any) -> dict[str, Any]:
    known = _known(host_value) and _known(vm_value)
    return {
        "host": host_value,
        "vm": vm_value,
        "known": known,
        "different": bool(known and host_value != vm_value),
    }


def _compare_sequence(host_value: Any, vm_value: Any) -> dict[str, Any]:
    host_list = _normalize_sequence(host_value)
    vm_list = _normalize_sequence(vm_value)
    known = bool(host_list and vm_list)
    return {
        "host": host_list,
        "vm": vm_list,
        "known": known,
        "different": bool(known and set(host_list) != set(vm_list)),
    }


def _comparison_notes(
    failed_required: list[str],
    unknown_required: list[str],
    review_items: list[str],
    unknown_review: list[str],
) -> list[str]:
    notes: list[str] = []
    if failed_required:
        notes.append(
            "Required separation indicators matched: "
            + ", ".join(failed_required)
            + ". Re-check VM network mode or VPN placement."
        )
    if unknown_required:
        notes.append(
            "Required separation indicators were unavailable: "
            + ", ".join(unknown_required)
            + ". Re-run checks with working connectivity."
        )
    if review_items:
        notes.append(
            "Advisory indicators matched: "
            + ", ".join(review_items)
            + ". This may indicate shared routing or DNS leakage."
        )
    if unknown_review:
        notes.append(
            "Advisory indicators were unavailable: "
            + ", ".join(unknown_review)
            + ". Confirm manually if needed."
        )
    if not notes:
        notes.append("Public IP, local IP, gateway, and DNS resolvers differ between reports.")
    notes.append(
        "This tool is educational and defensive. It does not prove anonymity or authorize policy violations."
    )
    return notes


def _known(value: Any) -> bool:
    return value is not None and value != "" and value != []


def _normalize_sequence(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [str(item) for item in value if item not in (None, "")]
    return [str(value)]


def _display_value(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) or "unavailable"
    return str(value if _known(value) else "unavailable")


def _extract_ip_from_response(body: str, content_type: str) -> str | None:
    if "json" in content_type.lower() or body.startswith("{"):
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            data = {}
        for key in ("ip", "origin", "query", "address"):
            candidate = data.get(key)
            if isinstance(candidate, str):
                match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", candidate)
                if match and _is_ip(match.group(1)):
                    return match.group(1)
    match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", body)
    return match.group(1) if match and _is_ip(match.group(1)) else None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            result.append(value)
            seen.add(value)
    return result


def _parse_windows_dns(output: str) -> list[str]:
    resolvers: list[str] = []
    collecting = False
    for line in output.splitlines():
        if "DNS Servers" in line:
            collecting = True
            value = line.split(":", 1)[-1].strip()
            if value:
                resolvers.append(value)
            continue
        if collecting:
            stripped = line.strip()
            if not stripped:
                collecting = False
            elif _is_ip(stripped.split()[0]):
                resolvers.append(stripped.split()[0])
            elif ":" in line:
                collecting = False
    return _unique([item for item in resolvers if _is_ip(item)])


def _parse_windows_interfaces(output: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if not line:
            continue
        if not line.startswith(" ") and line.endswith(":"):
            if current:
                interfaces.append(current)
            current = {"name": line[:-1], "ipv4": []}
            continue
        if current is None or ":" not in line:
            continue
        key, value = [part.strip() for part in line.split(":", 1)]
        clean_key = key.replace(".", "").lower()
        if clean_key == "description":
            current["description"] = value
        elif clean_key == "physical address":
            current["mac"] = value
        elif clean_key.startswith("ipv4 address"):
            current.setdefault("ipv4", []).append(value.split("(")[0].strip())
        elif clean_key == "media state":
            current["status"] = value
        elif clean_key == "dhcp enabled":
            current["dhcp_enabled"] = value
    if current:
        interfaces.append(current)
    return [item for item in interfaces if item.get("ipv4") or item.get("mac")]


def _parse_ifconfig(output: str) -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in output.splitlines():
        if line and not line.startswith(("\t", " ")):
            if current:
                interfaces.append(current)
            current = {"name": line.split(":", 1)[0], "ipv4": []}
        elif current is not None:
            inet_match = re.search(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})", line)
            mac_match = re.search(r"\bether\s+([0-9a-fA-F:]{17})", line)
            if inet_match:
                current.setdefault("ipv4", []).append(inet_match.group(1))
            if mac_match:
                current["mac"] = mac_match.group(1)
    if current:
        interfaces.append(current)
    return interfaces


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vmnetsplit.py",
        description="Defensive toolkit for checking host/VM network separation.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="collect network data and write reports")
    check.add_argument("--label", help="label for this report, such as host or vm")
    check.add_argument(
        "--ip-endpoint",
        default=os.environ.get("VMNETSPLIT_IP_ENDPOINT", DEFAULT_PUBLIC_IP_ENDPOINT),
        help="public IP check endpoint, default: %(default)s",
    )
    check.add_argument("--timeout", type=int, default=8, help="HTTP timeout in seconds")
    check.add_argument("--output-dir", default="reports", help="directory for report files")

    compare = subparsers.add_parser("compare", help="compare host and VM JSON reports")
    compare.add_argument("host_report", type=Path, help="host report JSON path")
    compare.add_argument("vm_report", type=Path, help="VM report JSON path")
    compare.add_argument("--output-dir", default="reports", help="directory for comparison files")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        report = build_check_report(args.ip_endpoint, args.timeout, args.label)
        timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        label = re.sub(r"[^a-zA-Z0-9_-]+", "-", args.label or "check").strip("-").lower()
        basename = f"vmnetsplit_{label}_{timestamp}"
        json_path, markdown_path = write_reports(report, Path(args.output_dir), basename)
        print(f"Wrote JSON report: {json_path}")
        print(f"Wrote Markdown report: {markdown_path}")
        print(f"Local IP: {report['network'].get('local_ip') or 'unavailable'}")
        print(f"Public IP: {report['network'].get('public_ip') or 'unavailable'}")
        return 0

    if args.command == "compare":
        host_report = load_json(args.host_report)
        vm_report = load_json(args.vm_report)
        report = compare_reports(host_report, vm_report)
        timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        json_path, markdown_path = write_reports(
            report, Path(args.output_dir), f"vmnetsplit_comparison_{timestamp}"
        )
        print(f"Status: {report['status']}")
        print(report["summary"])
        print(f"Wrote JSON comparison: {json_path}")
        print(f"Wrote Markdown comparison: {markdown_path}")
        return 0 if report["status"] in {"pass", "review"} else 2

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
