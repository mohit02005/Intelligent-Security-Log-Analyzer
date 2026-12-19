import unittest
import tempfile
from pathlib import Path

from analyzer import analyze_logs


class TestSecurityLogAnalyzer(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log_file = Path(self.temp_dir.name) / "test_auth.log"

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_logs(self, content):
        self.log_file.write_text(content, encoding="utf-8")
        return self.log_file

    def test_failed_and_successful_logins(self):
        self.write_logs(
            "Dec 19 09:01:03 Ruby sshd[1001]: Failed password for "
            "admin from 203.0.113.45 port 5001 ssh2\n"
            "Dec 19 09:01:15 Ruby sshd[1002]: Failed password for "
            "root from 203.0.113.45 port 5002 ssh2\n"
            "Dec 19 09:04:12 Ruby sshd[1003]: Accepted password for "
            "analyst from 198.51.100.24 port 5020 ssh2\n"
        )

        result = analyze_logs(self.log_file, threshold=2)

        self.assertEqual(result["total_lines"], 3)
        self.assertEqual(result["failed_attempts"]["203.0.113.45"], 2)
        self.assertEqual(result["successful_logins"]["198.51.100.24"], 1)
        self.assertIn("203.0.113.45", result["suspicious_ips"])

    def test_threshold_changes_detection(self):
        self.write_logs(
            "Dec 19 09:01:03 Ruby sshd[1001]: Failed password for "
            "admin from 203.0.113.45 port 5001 ssh2\n"
            "Dec 19 09:01:15 Ruby sshd[1002]: Failed password for "
            "root from 203.0.113.45 port 5002 ssh2\n"
        )

        result = analyze_logs(self.log_file, threshold=3)

        self.assertEqual(result["failed_attempts"]["203.0.113.45"], 2)
        self.assertNotIn("203.0.113.45", result["suspicious_ips"])

    def test_invalid_ip_is_ignored(self):
        self.write_logs(
            "Dec 19 09:01:03 Ruby sshd[1001]: Failed password for "
            "admin from 999.999.999.999 port 5001 ssh2\n"
        )

        result = analyze_logs(self.log_file, threshold=1)

        self.assertEqual(result["total_lines"], 1)
        self.assertEqual(sum(result["failed_attempts"].values()), 0)
        self.assertEqual(len(result["suspicious_ips"]), 0)


if __name__ == "__main__":
    unittest.main()
