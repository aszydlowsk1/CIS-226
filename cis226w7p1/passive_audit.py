#!/usr/bin/env python3
"""
Passive Web Application Security Audit, version 3.0

Performs passive (non-intrusive) security checks against a web application
you are authorized to test, such as a locally hosted OWASP Juice Shop.

Passive means: read-only GET requests to the home page and a few well-known
public paths. No logins, no forms, no attack payloads, no fuzzing.

Usage:
    python passive_audit.py
    python passive_audit.py --url http://localhost:3000 --output report.txt
    python passive_audit.py --test

Exit codes: 0 audit completed, 1 could not complete, 2 target rejected.
"""

import argparse
import hashlib
import ipaddress
import re
import sys
import threading
import unittest
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from requests.structures import CaseInsensitiveDict

VERSION = "3.0"
DEFAULT_TARGET = "http://localhost:3000"
DEFAULT_TIMEOUT = 10.0
MAX_BODY_BYTES = 1024 * 1024
MAX_PRINT_LENGTH = 200
MIN_HSTS_SECONDS = 15552000
USER_AGENT = "PassiveSecurityAuditor/3.0 (authorized testing only)"

PASS, FAIL, INFO = "PASS", "FAIL", "INFO"
HIGH, MEDIUM, LOW, NONE = "HIGH", "MEDIUM", "LOW", "NONE"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2, NONE: 3}

INFO_LEAK_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version")
UNSAFE_REFERRER_VALUES = ("unsafe-url", "no-referrer-when-downgrade")

# (path, kind, severity if the path is publicly readable)
PATH_CHECKS = (
    ("robots.txt", "robots", NONE),
    (".well-known/security.txt", "securitytxt", NONE),
    ("ftp", "exposure", MEDIUM),
    ("metrics", "exposure", MEDIUM),
    (".git/HEAD", "exposure", HIGH),
    (".env", "exposure", HIGH),
)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

def clean(text):
    """Make server-supplied text safe to print: no control characters, capped length."""
    text = "".join(ch if ch.isprintable() else "?" for ch in str(text))
    if len(text) > MAX_PRINT_LENGTH:
        text = text[:MAX_PRINT_LENGTH] + "..."
    return text


@dataclass
class FetchResult:
    url: str
    status: Optional[int] = None
    headers: CaseInsensitiveDict = field(default_factory=CaseInsensitiveDict)
    set_cookies: list = field(default_factory=list)
    body: bytes = b""
    error: Optional[str] = None


@dataclass
class Finding:
    section: str
    status: str
    severity: str
    title: str
    detail: str = ""


class AuditReport:
    """Collects findings, calculates the score, and renders the plain-text report."""

    def __init__(self, target):
        self.target = target
        self.findings = []

    def add(self, section, status, severity, title, detail=""):
        severity = severity if status == FAIL else NONE
        self.findings.append(Finding(section, status, severity, clean(title), clean(detail)))

    def count(self, status, severity=None):
        return sum(
            1 for f in self.findings
            if f.status == status and (severity is None or f.severity == severity)
        )

    def score(self):
        passed, failed = self.count(PASS), self.count(FAIL)
        if passed + failed == 0:
            return None
        return passed / (passed + failed) * 100

    def render(self):
        bar = "=" * 60
        lines = [bar, "PASSIVE WEB APPLICATION SECURITY AUDIT (v" + VERSION + ")", bar,
                 "Target: " + self.target,
                 "Mode:   Passive (read-only GET requests, no payloads, no logins)"]
        current = None
        for f in self.findings:
            if f.section != current:
                current = f.section
                lines += ["", "--- " + current + " ---"]
            tag = "[FAIL:" + f.severity + "]" if f.status == FAIL else "[" + f.status + "]"
            lines.append(tag + " " + f.title)
            if f.detail:
                lines.append("       " + f.detail)

        lines += ["", bar, "AUDIT SUMMARY", bar,
                  "Passed checks:        " + str(self.count(PASS)),
                  "Failed checks:        " + str(self.count(FAIL)) +
                  " (HIGH " + str(self.count(FAIL, HIGH)) +
                  ", MEDIUM " + str(self.count(FAIL, MEDIUM)) +
                  ", LOW " + str(self.count(FAIL, LOW)) + ")",
                  "Informational notes:  " + str(self.count(INFO))]
        score = self.score()
        if score is None:
            lines.append("Security check score: not available (no scorable checks)")
        else:
            lines.append("Security check score: {:.1f}% (passed / (passed + failed))".format(score))

        failed = sorted((f for f in self.findings if f.status == FAIL),
                        key=lambda f: SEVERITY_ORDER[f.severity])
        if failed:
            lines += ["", "Fix these first (highest severity first):"]
            for number, f in enumerate(failed, 1):
                lines.append(str(number) + ". [" + f.severity + "] " + f.title)
        lines += ["", "Note: this is a basic passive audit score, not a formal security rating."]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Safe networking
# ---------------------------------------------------------------------------

def is_local_host(hostname):
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def validate_target(url, allow_remote=False):
    """Return (base_url, None) if the target is acceptable, otherwise (None, reason)."""
    try:
        parsed = urlparse(url)
        parsed.port  # reading the port raises ValueError if it is invalid
    except ValueError:
        return None, "The URL is not valid."
    if parsed.scheme.lower() not in ("http", "https"):
        return None, "Only http:// and https:// URLs are allowed."
    if not parsed.hostname:
        return None, "The URL has no host name."
    if parsed.username or parsed.password:
        return None, "URLs containing a user name or password are not allowed."
    if not allow_remote and not is_local_host(parsed.hostname):
        return None, ("Target is not a local address. Passive audits default to localhost only. "
                      "Use --allow-remote only if you have written authorization.")
    return parsed.scheme.lower() + "://" + parsed.netloc + "/", None


def fetch(url, timeout=DEFAULT_TIMEOUT):
    """One read-only GET request. Never follows redirects, never reads more than 1 MB."""
    try:
        response = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=timeout,
                                allow_redirects=False, stream=True)
        try:
            body = b""
            for chunk in response.iter_content(chunk_size=8192):
                body += chunk
                if len(body) >= MAX_BODY_BYTES:
                    body = body[:MAX_BODY_BYTES]
                    break
            raw_headers = getattr(response.raw, "headers", None)
            if raw_headers is not None and hasattr(raw_headers, "getlist"):
                set_cookies = raw_headers.getlist("Set-Cookie")
            else:
                single = response.headers.get("Set-Cookie")
                set_cookies = [single] if single else []
            return FetchResult(url, response.status_code, response.headers, set_cookies, body)
        finally:
            response.close()
    except requests.exceptions.SSLError as error:
        return FetchResult(url, error="TLS certificate problem: " + clean(error))
    except requests.exceptions.Timeout:
        return FetchResult(url, error="The request timed out.")
    except requests.exceptions.ConnectionError:
        return FetchResult(url, error="Could not connect. Make sure the target is running.")
    except requests.exceptions.RequestException as error:
        return FetchResult(url, error="Request error: " + clean(error))


# ---------------------------------------------------------------------------
# Passive checks
# ---------------------------------------------------------------------------

def check_security_headers(report, result, is_https):
    section = "1. Security Headers"
    headers = result.headers

    csp = headers.get("Content-Security-Policy")
    if csp is None:
        report.add(section, FAIL, MEDIUM, "Content-Security-Policy is missing",
                   "Helps prevent Cross-Site Scripting (XSS) and data injection.")
    else:
        weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp.lower()]
        if weak:
            report.add(section, FAIL, LOW, "Content-Security-Policy allows " + " and ".join(weak),
                       "These keywords weaken XSS protection.")
        else:
            report.add(section, PASS, NONE, "Content-Security-Policy is set")

    hsts = headers.get("Strict-Transport-Security")
    if not is_https:
        report.add(section, INFO, NONE, "Strict-Transport-Security not applicable",
                   "The target uses HTTP; HSTS only works over HTTPS.")
    elif hsts is None:
        report.add(section, FAIL, MEDIUM, "Strict-Transport-Security is missing",
                   "Browsers are not forced to use HTTPS.")
    else:
        match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        age = int(match.group(1)) if match else 0
        if age < MIN_HSTS_SECONDS:
            report.add(section, FAIL, LOW, "Strict-Transport-Security max-age is too short",
                       "Value is " + str(age) + " seconds; at least 15552000 (180 days) is recommended.")
        else:
            report.add(section, PASS, NONE, "Strict-Transport-Security is set")

    xcto = headers.get("X-Content-Type-Options")
    if xcto is None:
        report.add(section, FAIL, LOW, "X-Content-Type-Options is missing",
                   "Browsers may MIME-sniff responses.")
    elif xcto.strip().lower() != "nosniff":
        report.add(section, FAIL, LOW, "X-Content-Type-Options has the wrong value",
                   "Expected nosniff, got: " + xcto)
    else:
        report.add(section, PASS, NONE, "X-Content-Type-Options is nosniff")

    xfo = headers.get("X-Frame-Options")
    has_frame_ancestors = csp is not None and "frame-ancestors" in csp.lower()
    if has_frame_ancestors or (xfo and xfo.strip().upper() in ("DENY", "SAMEORIGIN")):
        report.add(section, PASS, NONE, "Clickjacking protection is set")
    elif xfo:
        report.add(section, FAIL, LOW, "X-Frame-Options has a weak value", "Value: " + xfo)
    else:
        report.add(section, FAIL, LOW, "Clickjacking protection is missing",
                   "Neither X-Frame-Options nor CSP frame-ancestors is set.")

    referrer = headers.get("Referrer-Policy")
    if referrer is None:
        report.add(section, FAIL, LOW, "Referrer-Policy is missing",
                   "Full URLs may leak to other sites through the Referer header.")
    elif referrer.split(",")[-1].strip().lower() in UNSAFE_REFERRER_VALUES:
        report.add(section, FAIL, LOW, "Referrer-Policy has an unsafe value", "Value: " + referrer)
    else:
        report.add(section, PASS, NONE, "Referrer-Policy is set")

    if headers.get("Permissions-Policy") is not None:
        report.add(section, PASS, NONE, "Permissions-Policy is set")
    else:
        extra = " Only the older Feature-Policy header was found." if headers.get("Feature-Policy") else ""
        report.add(section, FAIL, LOW, "Permissions-Policy is missing",
                   "Browser features (camera, microphone, location) are not restricted." + extra)


def check_cors(report, result):
    section = "2. Cross-Origin Sharing (CORS)"
    origin = result.headers.get("Access-Control-Allow-Origin")
    if origin is None:
        report.add(section, PASS, NONE, "CORS is not opened to other origins")
    elif origin.strip() == "*":
        report.add(section, FAIL, MEDIUM, "CORS allows any origin (wildcard)",
                   "Any website can read responses from this application.")
    else:
        report.add(section, INFO, NONE, "CORS allows a specific origin", "Origin: " + origin)


def check_information_disclosure(report, result):
    section = "3. Information Disclosure"
    leaks = [h for h in INFO_LEAK_HEADERS if result.headers.get(h) is not None]
    for header in leaks:
        report.add(section, FAIL, LOW, header + " header exposes technology details",
                   "Value: " + result.headers.get(header))
    if not leaks:
        report.add(section, PASS, NONE, "No common server version headers are exposed")


def parse_set_cookie(raw):
    """Split one Set-Cookie header into (cookie name, {lowercase attribute: value})."""
    parts = [part.strip() for part in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() or "(unnamed)"
    attributes = {}
    for part in parts[1:]:
        if part:
            key, _, value = part.partition("=")
            attributes[key.strip().lower()] = value.strip()
    return name, attributes


def check_cookies(report, result, is_https):
    section = "4. Cookie Security"
    if not result.set_cookies:
        report.add(section, INFO, NONE, "No cookies were set by the home page")
        return
    for raw in result.set_cookies:
        name, attrs = parse_set_cookie(raw)
        if "secure" in attrs:
            report.add(section, PASS, NONE, "Cookie '" + name + "': Secure flag is set")
        elif not is_https:
            report.add(section, INFO, NONE, "Cookie '" + name + "': Secure flag not set",
                       "The target uses HTTP, so the flag cannot apply yet.")
        else:
            report.add(section, FAIL, MEDIUM, "Cookie '" + name + "': Secure flag is missing",
                       "The cookie can be sent over unencrypted HTTP.")
        if "httponly" in attrs:
            report.add(section, PASS, NONE, "Cookie '" + name + "': HttpOnly flag is set")
        else:
            report.add(section, FAIL, MEDIUM, "Cookie '" + name + "': HttpOnly flag is missing",
                       "JavaScript can read this cookie, which increases XSS impact.")
        samesite = attrs.get("samesite")
        if not samesite:
            report.add(section, FAIL, LOW, "Cookie '" + name + "': SameSite is missing",
                       "Increases Cross-Site Request Forgery (CSRF) risk.")
        elif samesite.lower() == "none" and "secure" not in attrs:
            report.add(section, FAIL, MEDIUM, "Cookie '" + name + "': SameSite=None without Secure",
                       "Browsers reject or distrust this combination.")
        else:
            report.add(section, PASS, NONE, "Cookie '" + name + "': SameSite is " + samesite)


def get_baseline_hash(base_url, timeout):
    """Hash of the page the site returns for a URL that cannot exist (detects SPA fallbacks)."""
    probe = fetch(urljoin(base_url, "passive-audit-" + uuid.uuid4().hex), timeout)
    if probe.error or probe.status != 200:
        return None
    return hashlib.sha256(probe.body).hexdigest()


def parse_robots_disallow(body):
    text = body.decode("utf-8", errors="replace")
    found = [line.split(":", 1)[1].strip() for line in text.splitlines()
             if line.lower().startswith("disallow:") and line.split(":", 1)[1].strip()]
    return found[:10]


def check_public_paths(report, base_url, timeout):
    section = "5. Public Files and Exposed Paths"
    baseline = get_baseline_hash(base_url, timeout)
    for path, kind, severity in PATH_CHECKS:
        result = fetch(urljoin(base_url, path), timeout)
        if result.error:
            report.add(section, INFO, NONE, "/" + path + " could not be checked", result.error)
            continue
        soft_404 = (result.status == 200 and baseline is not None
                    and hashlib.sha256(result.body).hexdigest() == baseline)
        real = result.status == 200 and not soft_404

        if kind == "exposure":
            if real:
                report.add(section, FAIL, severity, "/" + path + " is publicly readable",
                           "HTTP 200, Content-Type: " + str(result.headers.get("Content-Type", "unknown")))
            else:
                reason = "the site returns its normal page" if soft_404 else "HTTP " + str(result.status)
                report.add(section, PASS, NONE, "/" + path + " is not exposed", reason)
        elif kind == "robots":
            if real:
                entries = parse_robots_disallow(result.body)
                report.add(section, INFO, NONE, "/robots.txt found",
                           "Disallow entries: " + (", ".join(entries) if entries else "none"))
            else:
                report.add(section, INFO, NONE, "/robots.txt not found")
        else:
            if real:
                report.add(section, PASS, NONE, "/.well-known/security.txt is published")
            else:
                report.add(section, INFO, NONE, "/.well-known/security.txt not found",
                           "Publishing one is recommended (RFC 9116).")


def build_report(base_url, timeout=DEFAULT_TIMEOUT):
    """Run every passive check. Returns (report, None) or (None, error message)."""
    home = fetch(base_url, timeout)
    if home.error:
        return None, home.error
    report = AuditReport(base_url)
    is_https = base_url.startswith("https://")
    if 300 <= home.status < 400:
        report.add("0. Connection", INFO, NONE, "The home page returned a redirect (HTTP " + str(home.status) + ")",
                   "Location: " + str(home.headers.get("Location", "not specified")) +
                   ". Only the redirect response was checked.")
    else:
        report.add("0. Connection", INFO, NONE, "Target reachable, HTTP status " + str(home.status))
    check_security_headers(report, home, is_https)
    check_cors(report, home)
    check_information_disclosure(report, home)
    check_cookies(report, home, is_https)
    check_public_paths(report, base_url, timeout)
    return report, None


def run_audit(url, timeout=DEFAULT_TIMEOUT, allow_remote=False, output=None):
    base_url, problem = validate_target(url, allow_remote)
    if problem:
        print("[ERROR] " + problem)
        return 2
    report, error = build_report(base_url, timeout)
    if error:
        print("[ERROR] " + error)
        return 1
    text = report.render()
    print(text)
    if output:
        try:
            with open(output, "w", encoding="utf-8") as handle:
                handle.write(text + "\n")
            print("\nReport saved to: " + output)
        except OSError as error:
            print("\n[ERROR] Could not save the report: " + str(error))
            return 1
    return 0


# ---------------------------------------------------------------------------
# Built-in test cases (run with: python passive_audit.py --test)
# ---------------------------------------------------------------------------

def make_result(headers=None, cookies=None, status=200, body=b""):
    return FetchResult("http://test/", status, CaseInsensitiveDict(headers or {}), cookies or [], body)


def statuses(report, section_prefix):
    return [(f.status, f.severity) for f in report.findings if f.section.startswith(section_prefix)]


HARDENED_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


class HelperTests(unittest.TestCase):
    def test_clean_removes_control_characters(self):
        self.assertEqual(clean("a\x1b[31mb\nc"), "a?[31mb?c")

    def test_clean_truncates_long_text(self):
        self.assertEqual(len(clean("x" * 500)), MAX_PRINT_LENGTH + 3)

    def test_is_local_host(self):
        self.assertTrue(is_local_host("localhost"))
        self.assertTrue(is_local_host("127.0.0.1"))
        self.assertTrue(is_local_host("::1"))
        self.assertFalse(is_local_host("example.com"))
        self.assertFalse(is_local_host("8.8.8.8"))

    def test_validate_target_accepts_localhost_and_drops_path(self):
        self.assertEqual(validate_target("http://localhost:3000/some/path?x=1"),
                         ("http://localhost:3000/", None))

    def test_validate_target_rejects_bad_input(self):
        for bad in ("ftp://localhost", "http://", "http://user:pw@localhost", "http://localhost:99999"):
            self.assertIsNone(validate_target(bad)[0], bad)

    def test_validate_target_remote_needs_flag(self):
        self.assertIsNone(validate_target("http://example.com")[0])
        self.assertEqual(validate_target("http://example.com", allow_remote=True)[0], "http://example.com/")

    def test_parse_set_cookie(self):
        name, attrs = parse_set_cookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.assertEqual(name, "sid")
        self.assertEqual(attrs, {"path": "/", "secure": "", "httponly": "", "samesite": "Lax"})

    def test_parse_robots_disallow(self):
        body = b"User-agent: *\nDisallow: /ftp\nDisallow:\nDisallow: /admin\n"
        self.assertEqual(parse_robots_disallow(body), ["/ftp", "/admin"])


class CheckTests(unittest.TestCase):
    def run_headers(self, headers, https=False):
        report = AuditReport("t")
        check_security_headers(report, make_result(headers), https)
        return report

    def test_hardened_headers_over_https_all_pass(self):
        report = self.run_headers(HARDENED_HEADERS, https=True)
        self.assertEqual(report.count(PASS), 6)
        self.assertEqual(report.count(FAIL), 0)

    def test_no_headers_over_http_gives_five_fails_and_one_info(self):
        report = self.run_headers({}, https=False)
        self.assertEqual(report.count(FAIL), 5)
        self.assertEqual(report.count(INFO), 1)

    def test_missing_hsts_over_https_is_medium(self):
        headers = dict(HARDENED_HEADERS)
        del headers["Strict-Transport-Security"]
        self.assertEqual(self.run_headers(headers, https=True).count(FAIL, MEDIUM), 1)

    def test_short_hsts_fails(self):
        headers = dict(HARDENED_HEADERS, **{"Strict-Transport-Security": "max-age=100"})
        self.assertEqual(self.run_headers(headers, https=True).count(FAIL, LOW), 1)

    def test_csp_unsafe_inline_fails_low(self):
        headers = dict(HARDENED_HEADERS, **{"Content-Security-Policy": "script-src 'unsafe-inline'; frame-ancestors 'self'"})
        self.assertEqual(self.run_headers(headers, https=True).count(FAIL, LOW), 1)

    def test_frame_ancestors_replaces_x_frame_options(self):
        headers = dict(HARDENED_HEADERS)
        del headers["X-Frame-Options"]
        self.assertEqual(self.run_headers(headers, https=True).count(FAIL), 0)

    def test_wrong_nosniff_value_fails(self):
        headers = dict(HARDENED_HEADERS, **{"X-Content-Type-Options": "sniff"})
        self.assertEqual(self.run_headers(headers, https=True).count(FAIL), 1)

    def test_unsafe_referrer_policy_fails(self):
        headers = dict(HARDENED_HEADERS, **{"Referrer-Policy": "unsafe-url"})
        self.assertEqual(self.run_headers(headers, https=True).count(FAIL), 1)

    def test_cors_wildcard_fails_medium(self):
        report = AuditReport("t")
        check_cors(report, make_result({"Access-Control-Allow-Origin": "*"}))
        self.assertEqual(statuses(report, "2"), [(FAIL, MEDIUM)])

    def test_cors_absent_passes(self):
        report = AuditReport("t")
        check_cors(report, make_result())
        self.assertEqual(statuses(report, "2"), [(PASS, NONE)])

    def test_information_disclosure(self):
        report = AuditReport("t")
        check_information_disclosure(report, make_result({"Server": "Apache/2.4.1", "X-Powered-By": "Express"}))
        self.assertEqual(report.count(FAIL, LOW), 2)
        clean_report = AuditReport("t")
        check_information_disclosure(clean_report, make_result())
        self.assertEqual(clean_report.count(PASS), 1)

    def test_good_cookie_over_https_passes_all(self):
        report = AuditReport("t")
        check_cookies(report, make_result(cookies=["sid=1; Secure; HttpOnly; SameSite=Strict"]), True)
        self.assertEqual((report.count(PASS), report.count(FAIL)), (3, 0))

    def test_bare_cookie_over_https_fails_three(self):
        report = AuditReport("t")
        check_cookies(report, make_result(cookies=["sid=1"]), True)
        self.assertEqual((report.count(FAIL, MEDIUM), report.count(FAIL, LOW)), (2, 1))

    def test_bare_cookie_over_http_marks_secure_as_info(self):
        report = AuditReport("t")
        check_cookies(report, make_result(cookies=["sid=1"]), False)
        self.assertEqual((report.count(INFO), report.count(FAIL)), (1, 2))

    def test_samesite_none_without_secure_fails_medium(self):
        report = AuditReport("t")
        check_cookies(report, make_result(cookies=["sid=1; HttpOnly; SameSite=None"]), False)
        self.assertEqual(report.count(FAIL, MEDIUM), 1)

    def test_no_cookies_is_info(self):
        report = AuditReport("t")
        check_cookies(report, make_result(), False)
        self.assertEqual(statuses(report, "4"), [(INFO, NONE)])

    def test_score_calculation(self):
        report = AuditReport("t")
        for _ in range(3):
            report.add("s", PASS, NONE, "ok")
        report.add("s", FAIL, LOW, "bad")
        report.add("s", INFO, NONE, "note")
        self.assertEqual(report.score(), 75.0)
        self.assertIsNone(AuditReport("t").score())

    def test_report_text_sorts_highest_severity_first(self):
        report = AuditReport("t")
        report.add("s", FAIL, LOW, "low one")
        report.add("s", FAIL, HIGH, "high one")
        text = report.render()
        self.assertLess(text.index("1. [HIGH] high one"), text.index("2. [LOW] low one"))


class LiveServerTests(unittest.TestCase):
    """Starts small local web servers and runs the real network code against them."""

    SPA_PAGE = b"<html><body>single page app</body></html>"

    def start(self, behavior):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                status, headers, body = behavior(self.path)
                self.send_response_only(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return "http://127.0.0.1:" + str(server.server_address[1]) + "/"

    def test_weak_server_is_flagged(self):
        def behavior(path):
            if path == "/":
                return 200, [("Server", "Apache/2.4.1"), ("Access-Control-Allow-Origin", "*"),
                             ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2; HttpOnly")], b"home"
            if path == "/robots.txt":
                return 200, [("Content-Type", "text/plain")], b"User-agent: *\nDisallow: /secret\n"
            if path == "/ftp":
                return 200, [("Content-Type", "text/html")], b"<h1>listing</h1>"
            return 404, [], b"not found"

        report, error = build_report(self.start(behavior), timeout=5)
        self.assertIsNone(error)
        titles = [f.title for f in report.findings if f.status == FAIL]
        self.assertIn("CORS allows any origin (wildcard)", titles)
        self.assertIn("Server header exposes technology details", titles)
        self.assertIn("/ftp is publicly readable", titles)
        self.assertIn("Cookie 'a': HttpOnly flag is missing", titles)
        self.assertNotIn("Cookie 'b': HttpOnly flag is missing", titles)
        self.assertNotIn("/metrics is publicly readable", titles)
        self.assertTrue(any("Disallow entries: /secret" in f.detail for f in report.findings))

    def test_hardened_server_passes_header_checks(self):
        def behavior(path):
            if path == "/":
                return 200, list(HARDENED_HEADERS.items()), b"home"
            return 404, [], b"not found"

        report, error = build_report(self.start(behavior), timeout=5)
        self.assertIsNone(error)
        self.assertEqual(report.count(FAIL), 0)

    def test_single_page_app_fallback_is_not_a_false_positive(self):
        def behavior(path):
            return 200, [("Content-Type", "text/html")], self.SPA_PAGE

        report, error = build_report(self.start(behavior), timeout=5)
        self.assertIsNone(error)
        titles = [f.title for f in report.findings if f.status == FAIL]
        self.assertFalse([t for t in titles if "publicly readable" in t])
        self.assertTrue(any(f.title == "/robots.txt not found" for f in report.findings))

    def test_redirects_are_not_followed(self):
        def behavior(path):
            return 302, [("Location", "/login")], b""

        result = fetch(self.start(behavior), timeout=5)
        self.assertEqual(result.status, 302)
        self.assertEqual(result.headers.get("Location"), "/login")

    def test_unreachable_target_returns_error(self):
        report, error = build_report("http://127.0.0.1:9/", timeout=2)
        self.assertIsNone(report)
        self.assertIn("Could not connect", error)

    def test_run_audit_exit_codes(self):
        self.assertEqual(run_audit("http://example.com"), 2)
        self.assertEqual(run_audit("http://127.0.0.1:9/", timeout=2), 1)


def run_self_tests():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if outcome.wasSuccessful() else 1


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def positive_number(text):
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return value


def main():
    parser = argparse.ArgumentParser(description="Passive web application security audit.")
    parser.add_argument("--url", default=DEFAULT_TARGET, help="target to audit (default: " + DEFAULT_TARGET + ")")
    parser.add_argument("--timeout", type=positive_number, default=DEFAULT_TIMEOUT, help="seconds per request")
    parser.add_argument("--output", help="also save the report to this text file")
    parser.add_argument("--allow-remote", action="store_true",
                        help="allow non-local targets (only with written authorization)")
    parser.add_argument("--test", action="store_true", help="run the built-in test cases and exit")
    args = parser.parse_args()

    if args.test:
        return run_self_tests()
    return run_audit(args.url, args.timeout, args.allow_remote, args.output)


if __name__ == "__main__":
    sys.exit(main())
