import ast
import sys
from pathlib import Path


class SecurityScanner(ast.NodeVisitor):
    """
    Python static-analysis scanner for detecting selected insecure
    coding patterns in instructor-provided Python source files.
    """

    SECRET_KEYWORDS = (
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "token",
        "credential",
        "private_key",
    )

    WEAK_HASHES = {"md5", "sha1"}

    def __init__(self, filename):
        self.filename = str(filename)
        self.issues = []

    def report(self, node, rule_id, message, severity="HIGH"):
        self.issues.append({
            "file": self.filename,
            "line": node.lineno,
            "rule": rule_id,
            "severity": severity,
            "message": message,
        })

    def visit_Call(self, node):
        # SEC-001: Detect eval() and exec()
        if isinstance(node.func, ast.Name):
            if node.func.id in {"eval", "exec"}:
                self.report(
                    node,
                    "SEC-001",
                    f"Avoid '{node.func.id}()' because it may execute "
                    "untrusted code.",
                )

        # SEC-002: Detect subprocess shell=True
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in {"run", "call", "Popen", "check_call",
                                   "check_output"}:
                for keyword in node.keywords:
                    if keyword.arg == "shell":
                        if isinstance(keyword.value, ast.Constant):
                            if keyword.value.value is True:
                                self.report(
                                    node,
                                    "SEC-002",
                                    "subprocess shell=True may allow "
                                    "command injection.",
                                )

        # SEC-003: Detect unsafe pickle deserialization
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                module = node.func.value.id
                method = node.func.attr

                if module == "pickle" and method in {"load", "loads"}:
                    self.report(
                        node,
                        "SEC-003",
                        "Untrusted pickle data may execute arbitrary code.",
                    )

                # SEC-004: Detect unsafe YAML loading
                if module == "yaml" and method == "load":
                    safe_loader = any(
                        keyword.arg == "Loader"
                        and isinstance(keyword.value, ast.Attribute)
                        and isinstance(keyword.value.value, ast.Name)
                        and keyword.value.value.id == "yaml"
                        and keyword.value.attr in {
                            "SafeLoader",
                            "CSafeLoader",
                        }
                        for keyword in node.keywords
                    )

                    if not safe_loader:
                        self.report(
                            node,
                            "SEC-004",
                            "Use yaml.safe_load() or a safe YAML loader "
                            "instead of yaml.load().",
                        )

        # SEC-006: Detect weak cryptographic hash algorithms
        # Catches hashlib.md5(...), hashlib.sha1(...), and
        # hashlib.new("md5"/"sha1"), wherever the call appears
        # (assignment, comparison, chained method call, argument, etc.).
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                if node.func.value.id == "hashlib":
                    if node.func.attr in self.WEAK_HASHES:
                        self.report(
                            node,
                            "SEC-006",
                            f"Weak hash algorithm "
                            f"'{node.func.attr}' detected.",
                            severity="MEDIUM",
                        )
                    elif node.func.attr == "new" and node.args:
                        first = node.args[0]
                        if (
                            isinstance(first, ast.Constant)
                            and isinstance(first.value, str)
                            and first.value.lower() in self.WEAK_HASHES
                        ):
                            self.report(
                                node,
                                "SEC-006",
                                f"Weak hash algorithm "
                                f"'{first.value}' detected.",
                                severity="MEDIUM",
                            )

        self.generic_visit(node)

    def visit_Assign(self, node):
        # SEC-005: Detect hardcoded secrets in assignments
        if isinstance(node.value, ast.Constant):
            if isinstance(node.value.value, str):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        variable = target.id.lower()

                        if any(
                            keyword in variable
                            for keyword in self.SECRET_KEYWORDS
                        ):
                            if node.value.value.strip():
                                self.report(
                                    node,
                                    "SEC-005",
                                    f"Potential hardcoded secret in "
                                    f"variable '{target.id}'.",
                                )

        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        # SEC-005: Detect secrets in annotated assignments
        if isinstance(node.target, ast.Name) and node.value is not None:
            if isinstance(node.value, ast.Constant):
                if isinstance(node.value.value, str):
                    variable = node.target.id.lower()

                    if any(
                        keyword in variable
                        for keyword in self.SECRET_KEYWORDS
                    ):
                        if node.value.value.strip():
                            self.report(
                                node,
                                "SEC-005",
                                f"Potential hardcoded secret in "
                                f"variable '{node.target.id}'.",
                            )

        self.generic_visit(node)

    def visit_Import(self, node):
        # SEC-007: Detect insecure or outdated cryptographic modules
        for alias in node.names:
            if alias.name == "telnetlib":
                self.report(
                    node,
                    "SEC-007",
                    "Telnet transmits data without encryption. "
                    "Consider SSH instead.",
                    severity="MEDIUM",
                )

        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        # SEC-007: Detect insecure imports
        if node.module == "telnetlib":
            self.report(
                node,
                "SEC-007",
                "Telnet transmits data without encryption. "
                "Consider SSH instead.",
                severity="MEDIUM",
            )

        self.generic_visit(node)


def scan_file(filepath):
    """
    Read and parse a Python file, then return detected security issues.
    """
    path = Path(filepath)

    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as error:
        return [{
            "file": str(path),
            "line": error.lineno or 0,
            "rule": "SEC-000",
            "severity": "ERROR",
            "message": f"Python syntax error: {error.msg}",
        }]
    except (OSError, UnicodeError) as error:
        return [{
            "file": str(path),
            "line": 0,
            "rule": "SEC-000",
            "severity": "ERROR",
            "message": f"Unable to read file: {error}",
        }]

    scanner = SecurityScanner(path)
    scanner.visit(tree)

    return scanner.issues


def scan_directory(directory):
    """
    Recursively scan Python files in a directory.
    """
    results = []

    for filepath in Path(directory).rglob("*.py"):
        results.extend(scan_file(filepath))

    return results


def print_results(issues):
    """
    Display findings in a readable security-report format.
    """
    if not issues:
        print("No security issues detected.")
        return

    for issue in issues:
        print(
            f"{issue['file']}:{issue['line']} "
            f"[{issue['rule']}] [{issue['severity']}] "
            f"{issue['message']}"
        )

    print(f"\nTotal findings: {len(issues)}")


def run_tests():
    """
    Test the scanner against known insecure and secure code samples.
    """
    test_cases = [
        (
            "eval(user_input)",
            {"SEC-001"},
        ),
        (
            "exec(user_code)",
            {"SEC-001"},
        ),
        (
            "subprocess.run(command, shell=True)",
            {"SEC-002"},
        ),
        (
            "pickle.loads(data)",
            {"SEC-003"},
        ),
        (
            "yaml.load(data)",
            {"SEC-004"},
        ),
        (
            "password = 'admin123'",
            {"SEC-005"},
        ),
        (
            "api_key: str = 'ABC123'",
            {"SEC-005"},
        ),
        (
            "hashlib.md5(data)",
            {"SEC-006"},
        ),
        (
            "digest = hashlib.sha1(data).hexdigest()",
            {"SEC-006"},
        ),
        (
            "if hashlib.md5(data).hexdigest() == expected:\n    pass",
            {"SEC-006"},
        ),
        (
            "hashlib.new('md5', data)",
            {"SEC-006"},
        ),
        (
            "hashlib.sha256(data)",
            set(),
        ),
        (
            "import telnetlib",
            {"SEC-007"},
        ),
        (
            "eval(user_input)\npassword = 'secret'\n"
            "subprocess.run(cmd, shell=True)",
            {"SEC-001", "SEC-002", "SEC-005"},
        ),
        (
            "yaml.safe_load(data)",
            set(),
        ),
        (
            "pickle.dumps(data)",
            set(),
        ),
        (
            "password = ''",
            set(),
        ),
        (
            "print('Hello World')",
            set(),
        ),
    ]

    passed = 0
    failed = 0

    for index, (source, expected_rules) in enumerate(test_cases, start=1):
        scanner = SecurityScanner(f"test_{index}.py")
        scanner.visit(ast.parse(source))

        detected_rules = {
            issue["rule"]
            for issue in scanner.issues
        }

        if detected_rules == expected_rules:
            print(f"Test {index}: PASS")
            passed += 1
        else:
            print(f"Test {index}: FAIL")
            print(f"  Expected: {expected_rules}")
            print(f"  Detected: {detected_rules}")
            failed += 1

    print(f"\nTests passed: {passed}/{len(test_cases)}")
    print(f"Tests failed: {failed}/{len(test_cases)}")

    return failed == 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(
            "Usage:\n"
            "  python security_scanner.py file.py\n"
            "  python security_scanner.py directory/\n"
            "  python security_scanner.py --test"
        )
        sys.exit(1)

    if sys.argv[1] == "--test":
        sys.exit(0 if run_tests() else 1)

    target = Path(sys.argv[1])

    if target.is_file():
        findings = scan_file(target)
    elif target.is_dir():
        findings = scan_directory(target)
    else:
        print(f"Error: Target '{target}' does not exist.")
        sys.exit(1)

    print_results(findings)

    sys.exit(1 if findings else 0)
