#!/usr/bin/env python3
"""
Banner Grabber (Final Version)

Purpose:
    Retrieve service banners from a host and one or more TCP ports for
    authorized security testing, network inventory, and service verification,
    then analyze each banner for information exposure.

Usage:
    python banner_grabber.py <host> <ports> [options]

Examples:
    python banner_grabber.py scanme.nmap.org 22
    python banner_grabber.py scanme.nmap.org 22,80 --authorized
    python banner_grabber.py example.com 443 --authorized --report results.json
    python banner_grabber.py 127.0.0.1 2222 --http-probe
    python banner_grabber.py --selftest

Only scan systems you own or have explicit permission to test.
"""

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import unittest
from datetime import datetime


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

DEFAULT_TIMEOUT = 5.0
MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 30.0
MAX_BANNER_SIZE = 4096
MIN_PORT = 1
MAX_PORT = 65535
MAX_PORTS_PER_RUN = 10

HTTP_PORTS = {80, 8000, 8008, 8080, 8888}
TLS_PORTS = {443, 465, 636, 993, 995, 8443}
HTTPS_PROBE_PORTS = {443, 8443}

COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP Control",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP Alternate",
    8443: "HTTPS Alternate",
}

# Patterns used to find software identification inside a banner.
SIGNATURES = [
    ("SSH identification string",
     re.compile(r"^SSH-\d\.\d+-(.+)$", re.MULTILINE)),
    ("HTTP Server header",
     re.compile(r"^Server:\s*(.+)$", re.MULTILINE | re.IGNORECASE)),
    ("HTTP X-Powered-By header",
     re.compile(r"^X-Powered-By:\s*(.+)$", re.MULTILINE | re.IGNORECASE)),
    ("Service greeting (FTP/SMTP/POP3/IMAP)",
     re.compile(r"^(?:220[ -]|\+OK|\* OK)\s*(.+)$", re.MULTILINE)),
]

VERSION_PATTERN = re.compile(r"\d+(?:\.\d+)+")
HOST_PATTERN = re.compile(r"^[A-Za-z0-9._:\-]+$")


# ---------------------------------------------------------
# Input Validation
# ---------------------------------------------------------

def validate_host(host):
    """Return True if host is a safe IP address or resolvable hostname."""

    if not host or len(host) > 253:
        return False

    if host.startswith("-"):
        return False

    if not HOST_PATTERN.match(host):
        return False

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass

    try:
        socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return True
    except socket.gaierror:
        return False


def validate_port(port):
    """Return True if port is an integer from 1 to 65535."""

    return isinstance(port, int) and MIN_PORT <= port <= MAX_PORT


def parse_ports(text):
    """
    Convert a comma separated string such as '22,80,443' into a list of
    unique, validated port numbers. Raises ValueError for bad input.
    """

    ports = []

    for piece in text.split(","):
        piece = piece.strip()

        if not piece.isdigit():
            raise ValueError("Ports must be whole numbers separated by commas.")

        port = int(piece)

        if not validate_port(port):
            raise ValueError("Each port must be between 1 and 65535.")

        if port not in ports:
            ports.append(port)

    if not ports:
        raise ValueError("At least one port is required.")

    if len(ports) > MAX_PORTS_PER_RUN:
        raise ValueError(
            f"No more than {MAX_PORTS_PER_RUN} ports are allowed per run."
        )

    return ports


# ---------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------

def identify_service(port):
    """Return the commonly associated service name for a port (a hint only)."""

    return COMMON_SERVICES.get(port, "Unknown Service")


def sanitize_text(raw_bytes):
    """
    Decode received bytes and replace control characters so that a hostile
    server cannot inject terminal escape sequences into the output.
    """

    text = raw_bytes[:MAX_BANNER_SIZE].decode("utf-8", errors="replace")
    text = text.replace("\r", "")

    cleaned = []

    for character in text:
        if character == "\n" or character == "\t" or character.isprintable():
            cleaned.append(character)
        else:
            cleaned.append(".")

    return "".join(cleaned).strip()


def build_http_request(host):
    """Build a minimal HTTP HEAD request."""

    return (
        "HEAD / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "User-Agent: Authorized-Banner-Grabber/2.0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")


def read_banner(sock):
    """Try to read one chunk of data. Return b'' if nothing arrives in time."""

    try:
        return sock.recv(MAX_BANNER_SIZE)
    except socket.timeout:
        return b""


def collect_tls_details(tls_sock, verified):
    """Collect basic details about the negotiated TLS session."""

    details = {
        "version": tls_sock.version(),
        "cipher": (tls_sock.cipher() or ("unknown",))[0],
        "certificate_verified": verified,
        "certificate_sha256": "",
        "subject": "",
        "expires": "",
    }

    der_certificate = tls_sock.getpeercert(binary_form=True)

    if der_certificate:
        details["certificate_sha256"] = hashlib.sha256(
            der_certificate
        ).hexdigest()

    certificate = tls_sock.getpeercert()

    if certificate:
        details["expires"] = certificate.get("notAfter", "")

        for group in certificate.get("subject", ()):
            for key, value in group:
                if key == "commonName":
                    details["subject"] = value

    return details


# ---------------------------------------------------------
# Banner Collection
# ---------------------------------------------------------

def grab_banner(host, port, timeout=DEFAULT_TIMEOUT, force_http=False,
                force_tls=False, insecure_tls=False):
    """
    Connect to one TCP host and port and collect a banner.

    Steps:
        1. Open a TCP connection with a timeout.
        2. Wrap in TLS when the port is a TLS port or --tls is used.
        3. Read any banner the service volunteers.
        4. If nothing arrived and the service looks like HTTP, send a
           HEAD request and read the response.

    Returns a dictionary with the result.
    """

    result = {
        "host": host,
        "port": port,
        "service": identify_service(port),
        "status": "",
        "banner": "",
        "tls": None,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
    }

    use_tls = force_tls or port in TLS_PORTS
    use_http = force_http or port in HTTP_PORTS or port in HTTPS_PROBE_PORTS

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            active = sock

            if use_tls:
                context = ssl.create_default_context()

                if insecure_tls:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE

                active = context.wrap_socket(sock, server_hostname=host)

            try:
                data = read_banner(active)

                if not data and use_http:
                    active.sendall(build_http_request(host))
                    data = read_banner(active)

                if use_tls:
                    result["tls"] = collect_tls_details(
                        active, verified=not insecure_tls
                    )
            finally:
                if use_tls:
                    active.close()

            result["banner"] = sanitize_text(data)

            if use_tls:
                result["status"] = "Connected using TLS"
            else:
                result["status"] = "Connection successful"

    except socket.timeout:
        result["status"] = "Timeout"

    except ConnectionRefusedError:
        result["status"] = "Refused"

    except ssl.SSLError:
        result["status"] = "TLS Error"

    except socket.gaierror:
        result["status"] = "DNS Error"

    except OSError:
        result["status"] = "Network Error"

    return result


# ---------------------------------------------------------
# Banner Analysis (Critical Thinking Improvement)
# ---------------------------------------------------------

def analyze_banner(result):
    """
    Look for software identification inside the banner and rate the
    information exposure. This is NOT proof of a vulnerability.
    """

    analysis = {"exposure": "Not analyzed", "findings": [], "advice": ""}

    if not result["status"].startswith("Connect"):
        analysis["advice"] = "No connection was made, so no analysis was done."
        return analysis

    banner = result["banner"]

    if not banner:
        analysis["exposure"] = "None"
        analysis["advice"] = (
            "The service did not disclose a banner. This is good practice."
        )
        return analysis

    found_version = False

    for label, pattern in SIGNATURES:
        match = pattern.search(banner)

        if match:
            value = match.group(1).strip()
            analysis["findings"].append(f"{label}: {value}")

            if VERSION_PATTERN.search(value):
                found_version = True

    if found_version:
        analysis["exposure"] = "Product and version disclosed"
        analysis["advice"] = (
            "Hide or genericize version details where possible and keep the "
            "software patched. A disclosed version is not proof of a "
            "vulnerability."
        )
    elif analysis["findings"]:
        analysis["exposure"] = "Product name disclosed"
        analysis["advice"] = (
            "Consider removing product names from banners if the service "
            "allows it."
        )
    else:
        analysis["exposure"] = "Unrecognized banner"
        analysis["advice"] = "Review the banner manually for version details."

    return analysis


# ---------------------------------------------------------
# Output
# ---------------------------------------------------------

def display_result(result, analysis):
    """Print one result in a readable plain-text format."""

    print("\n" + "=" * 60)
    print("BANNER GRABBER RESULT")
    print("=" * 60)
    print(f"Target Host  : {result['host']}")
    print(f"Target Port  : {result['port']}")
    print(f"Service Hint : {result['service']}")
    print(f"Status       : {result['status']}")
    print(f"Timestamp    : {result['timestamp']}")

    if result["tls"]:
        tls = result["tls"]
        print(f"TLS Version  : {tls['version']}")
        print(f"TLS Cipher   : {tls['cipher']}")
        print(f"Cert Verified: {tls['certificate_verified']}")
        print(f"Cert SHA-256 : {tls['certificate_sha256']}")

    print("-" * 60)
    print("Banner:")
    print(result["banner"] if result["banner"] else "[No banner received]")
    print("-" * 60)
    print(f"Exposure     : {analysis['exposure']}")

    for finding in analysis["findings"]:
        print(f"Finding      : {finding}")

    print(f"Advice       : {analysis['advice']}")
    print("=" * 60)


def write_report(path, records):
    """
    Save results to a new JSON file. Existing files are never overwritten.
    Returns the SHA-256 hash of the saved report.
    """

    if not path.lower().endswith(".json"):
        raise ValueError("Report file name must end in .json")

    content = json.dumps(records, indent=2).encode("utf-8")

    with open(path, "xb") as report_file:
        report_file.write(content)

    return hashlib.sha256(content).hexdigest()


# ---------------------------------------------------------
# Built-in Test Cases
# ---------------------------------------------------------

def start_test_server(greeting=b"", reply=b""):
    """
    Start a one-connection TCP server on 127.0.0.1 and return its port.
    greeting is sent immediately; reply is sent after a request arrives.
    """

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(10)
    port = server.getsockname()[1]

    def serve():
        try:
            connection, _ = server.accept()
        except OSError:
            server.close()
            return

        with connection:
            connection.settimeout(3)

            try:
                if greeting:
                    connection.sendall(greeting)

                request = connection.recv(1024)

                if reply and request:
                    connection.sendall(reply)
            except OSError:
                pass

        server.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


class BannerGrabberTests(unittest.TestCase):

    def test_1_ssh_banner_known_result(self):
        port = start_test_server(
            greeting=b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
        )
        result = grab_banner("127.0.0.1", port, timeout=2)
        analysis = analyze_banner(result)
        self.assertEqual(result["status"], "Connection successful")
        self.assertEqual(
            result["banner"], "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
        )
        self.assertEqual(analysis["exposure"], "Product and version disclosed")

    def test_2_ftp_greeting_known_result(self):
        port = start_test_server(greeting=b"220 (vsFTPd 3.0.5)\r\n")
        result = grab_banner("127.0.0.1", port, timeout=2)
        analysis = analyze_banner(result)
        self.assertEqual(result["banner"], "220 (vsFTPd 3.0.5)")
        self.assertEqual(analysis["exposure"], "Product and version disclosed")

    def test_3_http_probe_when_server_is_silent(self):
        reply = (
            b"HTTP/1.1 200 OK\r\nServer: TestServer/1.0\r\n"
            b"Content-Length: 0\r\n\r\n"
        )
        port = start_test_server(reply=reply)
        result = grab_banner("127.0.0.1", port, timeout=1, force_http=True)
        analysis = analyze_banner(result)
        self.assertIn("Server: TestServer/1.0", result["banner"])
        self.assertEqual(analysis["exposure"], "Product and version disclosed")

    def test_4_closed_port_is_refused(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
        probe.close()
        result = grab_banner("127.0.0.1", closed_port, timeout=2)
        self.assertEqual(result["status"], "Refused")

    def test_5_silent_service_gives_no_banner(self):
        port = start_test_server()
        result = grab_banner("127.0.0.1", port, timeout=1)
        analysis = analyze_banner(result)
        self.assertEqual(result["banner"], "")
        self.assertEqual(analysis["exposure"], "None")

    def test_6_input_validation(self):
        self.assertTrue(validate_host("127.0.0.1"))
        self.assertFalse(validate_host("-oProxyCommand=bad"))
        self.assertFalse(validate_host("bad host;rm"))
        self.assertFalse(validate_host(""))
        self.assertTrue(validate_port(1))
        self.assertTrue(validate_port(65535))
        self.assertFalse(validate_port(0))
        self.assertFalse(validate_port(65536))
        self.assertEqual(parse_ports("22, 80,22,443"), [22, 80, 443])
        with self.assertRaises(ValueError):
            parse_ports("22,abc")
        with self.assertRaises(ValueError):
            parse_ports(",".join(str(n) for n in range(1, 12)))

    def test_7_terminal_escape_sequences_are_removed(self):
        cleaned = sanitize_text(b"\x1b[31mHELLO\x07\r\n")
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertIn("HELLO", cleaned)

    def test_8_report_never_overwrites(self):
        import os
        import tempfile

        folder = tempfile.mkdtemp()
        path = os.path.join(folder, "report.json")
        first_hash = write_report(path, [{"ok": True}])
        self.assertEqual(len(first_hash), 64)
        with self.assertRaises(FileExistsError):
            write_report(path, [{"ok": False}])
        with self.assertRaises(ValueError):
            write_report(os.path.join(folder, "report.txt"), [])


def run_selftest():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        BannerGrabberTests
    )
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if outcome.wasSuccessful() else 1


# ---------------------------------------------------------
# Main Program
# ---------------------------------------------------------

def confirm_authorization(already_confirmed):
    """Require the user to confirm permission to test the target."""

    if already_confirmed:
        return True

    try:
        answer = input(
            "Do you own this system or have written permission to "
            "test it? Type YES to continue: "
        )
    except EOFError:
        return False

    return answer.strip() == "YES"


def main():
    parser = argparse.ArgumentParser(
        description="Authorized TCP banner grabber with banner analysis"
    )
    parser.add_argument("host", nargs="?", help="Target hostname or IP")
    parser.add_argument("ports", nargs="?",
                        help="Port or comma separated ports, e.g. 22,80,443")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="Timeout in seconds (0.1 to 30, default 5)")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirm you have permission to test the target")
    parser.add_argument("--http-probe", action="store_true",
                        help="Send an HTTP HEAD request if no banner arrives")
    parser.add_argument("--tls", action="store_true",
                        help="Wrap the connection in TLS on any port")
    parser.add_argument("--insecure-tls", action="store_true",
                        help="Do not verify the TLS certificate "
                             "(banner collection only)")
    parser.add_argument("--report", metavar="FILE.json",
                        help="Save results to a new JSON file")
    parser.add_argument("--selftest", action="store_true",
                        help="Run the built-in test cases and exit")

    args = parser.parse_args()

    if args.selftest:
        sys.exit(run_selftest())

    if not args.host or not args.ports:
        parser.error("host and ports are required (or use --selftest)")

    if not validate_host(args.host):
        print("[ERROR] Invalid hostname or IP address.")
        sys.exit(1)

    try:
        ports = parse_ports(args.ports)
    except ValueError as error:
        print(f"[ERROR] {error}")
        sys.exit(1)

    if not MIN_TIMEOUT <= args.timeout <= MAX_TIMEOUT:
        print("[ERROR] Timeout must be between 0.1 and 30 seconds.")
        sys.exit(1)

    if not confirm_authorization(args.authorized):
        print("[ERROR] Authorization not confirmed. Exiting.")
        sys.exit(1)

    print("[*] Authorized Banner Grabber")
    print(f"[*] Target : {args.host}")
    print(f"[*] Ports  : {', '.join(str(p) for p in ports)}")
    print(f"[*] Timeout: {args.timeout}")

    records = []

    for port in ports:
        result = grab_banner(
            args.host,
            port,
            timeout=args.timeout,
            force_http=args.http_probe,
            force_tls=args.tls,
            insecure_tls=args.insecure_tls,
        )
        analysis = analyze_banner(result)
        display_result(result, analysis)
        records.append({"result": result, "analysis": analysis})

    if args.report:
        try:
            report_hash = write_report(args.report, records)
            print(f"[*] Report saved to {args.report}")
            print(f"[*] Report SHA-256: {report_hash}")
        except FileExistsError:
            print("[ERROR] Report file already exists. Not overwritten.")
            sys.exit(1)
        except (ValueError, OSError) as error:
            print(f"[ERROR] Could not save report: {error}")
            sys.exit(1)


if __name__ == "__main__":
    main()
