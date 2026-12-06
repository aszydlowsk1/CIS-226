"""
Network Port Scanner (improved version)

Scans one or more computers for open TCP ports (all 65535 by default, because an
attacker may use an unused high port), identifies the service
normally used on each port, grabs a short banner when the service sends one,
flags ports that are commonly risky, and saves a TXT and a CSV report.

Only scan computers you own or have written permission to scan.
"""

import argparse
import csv
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

DEFAULT_PORT_RANGE = "1-65535"
TIMEOUT = 0.5
BANNER_TIMEOUT = 1.0
MAX_WORKERS = 500
MAX_HOSTS = 256

RISKY_PORTS = {
    20: "FTP data - unencrypted file transfer",
    21: "FTP - sends passwords in clear text",
    23: "Telnet - sends passwords in clear text",
    25: "SMTP - can be abused for spam relay if misconfigured",
    69: "TFTP - no authentication",
    80: "HTTP - unencrypted web traffic",
    110: "POP3 - sends passwords in clear text",
    111: "RPC portmapper - exposes network services",
    135: "Microsoft RPC - common attack target",
    137: "NetBIOS - information leakage",
    139: "NetBIOS session - legacy file sharing",
    143: "IMAP - sends passwords in clear text",
    161: "SNMP - weak default community strings",
    445: "SMB - file sharing, ransomware target",
    512: "rexec - legacy remote execution",
    513: "rlogin - legacy remote login",
    514: "rsh - legacy remote shell",
    1433: "Microsoft SQL Server - database exposed",
    3306: "MySQL - database exposed",
    3389: "RDP - remote desktop, brute-force target",
    5432: "PostgreSQL - database exposed",
    5900: "VNC - remote desktop, often weak passwords",
    8080: "HTTP alternate - often admin or test web interface",
}


def parse_ports(text):
    """Turn text like '1-1024' or '22,80,443' or '1-100,443' into a sorted list of ports."""
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if not ports:
        raise ValueError("No ports were given.")
    for port in ports:
        if port < 1 or port > 65535:
            raise ValueError(f"Port {port} is outside the valid range 1-65535.")
    return sorted(ports)


def parse_targets(text):
    """Turn text like '192.168.1.5, scanme.example.com, 10.0.0.0/30' into a list of hosts."""
    targets = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        if "/" in item:
            network = ipaddress.ip_network(item, strict=False)
            hosts = [str(ip) for ip in network.hosts()] or [str(network.network_address)]
            if len(hosts) > MAX_HOSTS:
                raise ValueError(
                    f"{item} contains {len(hosts)} hosts. Limit is {MAX_HOSTS} per scan."
                )
            targets.extend(hosts)
        else:
            targets.append(item)
    seen = set()
    unique = []
    for target in targets:
        if target not in seen:
            seen.add(target)
            unique.append(target)
    return unique


def get_service_name(port):
    """Return the standard service name for a TCP port, or 'unknown'."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(sock):
    """Try to read a short banner from an already connected socket."""
    try:
        sock.settimeout(BANNER_TIMEOUT)
        data = sock.recv(256)
        text = data.decode("utf-8", errors="replace").strip()
        return " ".join(text.split())[:80]
    except (socket.timeout, OSError):
        return ""


def scan_port(target, port, timeout=TIMEOUT):
    """Check one TCP port. Returns a result dictionary if open, otherwise None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((target, port)) == 0:
                # Self-connect check: connecting to a closed port in the temporary
                # (ephemeral) port range on the same computer can connect the socket
                # to itself. That is a false positive, so it is ignored.
                if sock.getsockname() == sock.getpeername():
                    return None
                return {
                    "port": port,
                    "service": get_service_name(port),
                    "banner": grab_banner(sock),
                    "risk": RISKY_PORTS.get(port, ""),
                }
    except OSError:
        pass
    return None


def add_notes(results, expected):
    """Add investigation notes: unregistered ports and ports not on the approved list."""
    for r in results:
        notes = [r["risk"]] if r["risk"] else []
        if r["service"] == "unknown":
            notes.append("Unregistered port with no standard service - investigate, possible backdoor")
        if expected is not None and r["port"] not in expected:
            notes.append("NOT ON APPROVED LIST - investigate and close if not needed")
        r["risk"] = "; ".join(notes)
    return results


def scan_computer(target, ports, timeout=TIMEOUT, show_progress=True, expected=None):
    """Scan one computer for open ports. Returns a list of result dictionaries."""
    if show_progress:
        print(f"\nScanning: {target}")
        print("-" * 60)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        results = executor.map(lambda p: scan_port(target, p, timeout), ports)
        open_ports = [r for r in results if r is not None]

    open_ports.sort(key=lambda r: r["port"])
    add_notes(open_ports, expected)

    if show_progress:
        if not open_ports:
            print("No open ports found.")
        for r in open_ports:
            line = f"Port {r['port']:<5} OPEN  {r['service']:<12}"
            if r["banner"]:
                line += f" banner: {r['banner']}"
            print(line)
            if r["risk"]:
                print(f"           WARNING: {r['risk']}")
    return open_ports


def write_reports(report, start_time, duration, txt_name, csv_name):
    """Save the scan results to a text report and a CSV file."""
    with open(txt_name, "w", encoding="utf-8") as f:
        f.write("NETWORK PORT SCAN REPORT\n")
        f.write(f"Scan Date: {start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Scan Duration: {duration:.2f} seconds\n")
        f.write(f"Computers Scanned: {len(report)}\n")
        f.write("=" * 60 + "\n")
        for computer, ports in report:
            f.write(f"\nComputer: {computer}\n")
            if not ports:
                f.write("No open ports found.\n")
            for r in ports:
                f.write(f"Port {r['port']}: OPEN ({r['service']})\n")
                if r["banner"]:
                    f.write(f"  Banner: {r['banner']}\n")
                if r["risk"]:
                    f.write(f"  WARNING: {r['risk']}\n")
        total_open = sum(len(p) for _, p in report)
        total_risky = sum(1 for _, p in report for r in p if r["risk"])
        f.write("\n" + "=" * 60 + "\n")
        f.write(f"Total open ports: {total_open}\n")
        f.write(f"Open ports flagged as risky: {total_risky}\n")

    with open(csv_name, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["computer", "port", "state", "service", "banner", "risk_note"])
        for computer, ports in report:
            for r in ports:
                writer.writerow([computer, r["port"], "open", r["service"], r["banner"], r["risk"]])


def run_scan(targets, ports, timeout=TIMEOUT, txt_name="port_scan_report.txt",
             csv_name="port_scan_report.csv", show_progress=True, expected=None):
    """Scan every target, save reports, and return the report list."""
    start_time = datetime.now()
    report = []
    for computer in targets:
        try:
            socket.gethostbyname(computer)
        except socket.gaierror:
            print(f"Unable to resolve host: {computer}")
            continue
        report.append((computer, scan_computer(computer, ports, timeout, show_progress, expected)))
    duration = (datetime.now() - start_time).total_seconds()
    write_reports(report, start_time, duration, txt_name, csv_name)
    return report


def main():
    parser = argparse.ArgumentParser(description="Simple TCP network port scanner")
    parser.add_argument("targets", nargs="?", help="IPs, hostnames, or CIDR blocks separated by commas")
    parser.add_argument("-p", "--ports", default=DEFAULT_PORT_RANGE,
                        help="ports like 1-1024 or 22,80,443 (default 1-65535, all ports)")
    parser.add_argument("-e", "--expected", default=None,
                        help="approved open ports, like 22,80,443; any other open port is flagged")
    parser.add_argument("-t", "--timeout", type=float, default=TIMEOUT,
                        help="seconds to wait per port (default 0.5)")
    args = parser.parse_args()

    print("NETWORK PORT SCANNER")
    print("=" * 60)
    print("Only scan computers you own or have written permission to scan.")

    interactive = args.targets is None
    targets_text = args.targets
    ports_text = args.ports

    if interactive:
        targets_text = input("Enter IP addresses or hostnames separated by commas: ")
        entered = input(f"Enter ports to scan [{DEFAULT_PORT_RANGE}]: ").strip()
        if entered:
            ports_text = entered
        answer = input("Do you have permission to scan these computers? (yes/no): ")
        if answer.strip().lower() not in ("yes", "y"):
            print("Scan cancelled. Permission is required.")
            return 1

    try:
        targets = parse_targets(targets_text)
        ports = parse_ports(ports_text)
    except ValueError as error:
        print(f"Input error: {error}")
        return 1

    if not targets:
        print("No valid targets were entered.")
        return 1

    expected = None
    if args.expected:
        try:
            expected = set(parse_ports(args.expected))
        except ValueError as error:
            print(f"Input error: {error}")
            return 1

    print(f"Scanning {len(ports)} ports on {len(targets)} computer(s). Full scans can take a few minutes.")
    run_scan(targets, ports, timeout=args.timeout, expected=expected)
    print("\nScan completed.")
    print("Results saved to port_scan_report.txt and port_scan_report.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
