import html
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import windows_scap_audit as audit


class WindowsScapAuditTests(unittest.TestCase):
    def test_refuses_non_windows_execution(self):
        with patch.object(audit, "is_windows", return_value=False):
            with self.assertRaisesRegex(audit.AuditError, "Run this script on Windows"):
                audit.run_audit("", Path("reports"))

    def test_timeout_bounds(self):
        with patch.object(audit, "is_windows", return_value=True), \
             patch.object(audit, "is_admin", return_value=True), \
             patch.object(audit, "discover_scc", return_value=Path("C:/fake/cscc.exe")):
            with self.assertRaisesRegex(audit.AuditError, "Timeout must be"):
                audit.run_audit("fake", Path("reports"), timeout=1)

    def test_discovers_explicit_executable(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "cscc.exe"
            exe.write_text("stub")
            with patch.object(audit, "_is_reparse_point", return_value=False):
                self.assertEqual(audit.discover_scc(str(exe)), exe.resolve())

    def test_rejects_missing_scc(self):
        with self.assertRaises(audit.AuditError):
            audit.discover_scc("/no/such/cscc.exe")

    def test_html_escapes_untrusted_values(self):
        rendered = audit.build_html({"value": "<script>alert('x')</script>"})
        self.assertNotIn("<script>alert", rendered)
        self.assertIn("&lt;script&gt;", rendered)

    def test_snapshot_parser_accepts_json(self):
        with patch.object(audit, "is_windows", return_value=True), \
             patch.object(Path, "is_file", return_value=True), \
             patch.object(audit, "run_process", return_value=type("P", (), {
                 "returncode": 0, "stdout": '{"ComputerName":"TEST","SecureBoot":true}'})()):
            data = audit.collect_windows_snapshot()
        self.assertEqual(data["ComputerName"], "TEST")
        self.assertTrue(data["SecureBoot"])

    def test_private_file_is_exclusive(self):
        with tempfile.TemporaryDirectory() as d:
            p = audit.private_file(Path(d), "unit", ".txt")
            self.assertTrue(p.exists())
            self.assertEqual(p.stat().st_size, 0)
            p.write_text("first")
            p2 = audit.private_file(Path(d), "unit", ".txt")
            self.assertNotEqual(p, p2)

    def test_content_inventory_reads_profiles_from_xml(self):
        xml = """<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.example_win11">
          <title>Microsoft Windows 11 Security Benchmark</title>
          <Profile id="xccdf_org.example_profile_win11">
            <title>Windows 11 Level 1</title><platform idref="cpe:/o:microsoft:windows_11"/>
          </Profile></Benchmark>"""
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "content.xml"
            path.write_text(xml)
            items = audit.inventory_scap_content(path)
        self.assertEqual(len(items), 1)
        self.assertTrue(items[0]["windows_candidate"])
        self.assertEqual(items[0]["profile_id"], "xccdf_org.example_profile_win11")

    def test_content_inventory_reads_zip_without_extracting(self):
        xml = b'<Benchmark id="b"><title>Windows Benchmark</title><Profile id="p"><title>Windows Workstation</title></Profile></Benchmark>'
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / "content.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("nested/benchmark.xml", xml)
            items = audit.inventory_scap_content(archive)
            self.assertEqual(items[0]["profile_id"], "p")
            self.assertFalse((Path(d) / "nested").exists())

    def test_power_shell_payload_is_fixed_and_encoded(self):
        encoded = audit.base64.b64encode(audit.POWERSHELL_SNAPSHOT.encode("utf-16le")).decode()
        self.assertTrue(encoded)
        self.assertIn("Get-MpComputerStatus", audit.POWERSHELL_SNAPSHOT)
        self.assertIn("Get-NetFirewallProfile", audit.POWERSHELL_SNAPSHOT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
