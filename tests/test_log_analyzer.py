import os
import sys
import unittest
import json
import subprocess
import tempfile


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from log_analyzer import LogAnalyzer, filter_report_by_severity


class TestLogParsing(unittest.TestCase):
    def setUp(self):
        self.analyzer = LogAnalyzer(year=2026)

    def test_parse_auth_failed_line(self):
        line = (
            "Jan 10 12:00:01 server sshd[101]: Failed password for invalid user admin "
            "from 203.0.113.9 port 2222 ssh2"
        )
        event = self.analyzer.parse_line(line)

        self.assertIsNotNone(event)
        self.assertEqual(event.ip, "203.0.113.9")
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.action, "login")
        self.assertEqual(event.status, "failed")
        self.assertEqual(event.resource, "ssh")
        self.assertEqual(event.timestamp.year, 2026)

    def test_parse_web_login_line(self):
        line = '203.0.113.9 - - [10/Jan/2026:12:03:00 +0000] "GET /login HTTP/1.1" 401 210 "-" "UA"'
        event = self.analyzer.parse_line(line)

        self.assertIsNotNone(event)
        self.assertEqual(event.ip, "203.0.113.9")
        self.assertEqual(event.action, "web_login")
        self.assertEqual(event.status, "401")
        self.assertEqual(event.resource, "/login")
        self.assertEqual(event.timestamp.year, 2026)


class TestDetectionAndSeverity(unittest.TestCase):
    def setUp(self):
        self.analyzer = LogAnalyzer(year=2026)

    def test_failed_login_burst_severity_medium(self):
        # 6 failures in 10 minutes with threshold 5 -> medium (not 2x threshold)
        lines = []
        for second in range(6):
            lines.append(
                f"Jan 10 12:00:0{second} server sshd[10{second}]: Failed password for user{second} "
                "from 198.51.100.2 port 2222 ssh2"
            )
        events = self.analyzer.parse_logs("\n".join(lines))
        report = self.analyzer.detect(events, failed_threshold=5, failed_window_min=10)

        self.assertEqual(len(report["failed_login_bursts"]), 1)
        self.assertEqual(report["failed_login_bursts"][0]["severity"], "medium")

    def test_ip_anomaly_high_fail_no_success_is_high(self):
        # 10 failed auth attempts from same IP and no success -> high
        lines = []
        for second in range(10):
            lines.append(
                f"Jan 10 12:01:{second:02d} server sshd[20{second}]: Failed password for user{second} "
                "from 198.51.100.50 port 2222 ssh2"
            )
        events = self.analyzer.parse_logs("\n".join(lines))
        report = self.analyzer.detect(events, failed_threshold=5, failed_window_min=10)

        anomalies = [a for a in report["ip_anomalies"] if a["ip"] == "198.51.100.50"]
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0]["severity"], "high")
        self.assertIn("high_fail_no_success", anomalies[0]["reasons"])


class TestSeverityFilter(unittest.TestCase):
    def test_filter_report_by_severity(self):
        report = {
            "failed_login_bursts": [
                {"ip": "1.1.1.1", "severity": "medium"},
                {"ip": "2.2.2.2", "severity": "high"},
            ],
            "ip_anomalies": [
                {"ip": "3.3.3.3", "severity": "low"},
                {"ip": "4.4.4.4", "severity": "high"},
            ],
            "repeated_access_patterns": [
                {"ip": "5.5.5.5", "severity": "medium"},
            ],
        }

        filtered = filter_report_by_severity(report, "high")

        self.assertEqual(len(filtered["failed_login_bursts"]), 1)
        self.assertEqual(filtered["failed_login_bursts"][0]["ip"], "2.2.2.2")
        self.assertEqual(len(filtered["ip_anomalies"]), 1)
        self.assertEqual(filtered["ip_anomalies"][0]["ip"], "4.4.4.4")
        self.assertEqual(len(filtered["repeated_access_patterns"]), 0)


class TestCliIntegration(unittest.TestCase):
    def test_cli_json_out_with_min_severity(self):
        sample_lines = [
            "Jan 10 12:00:01 server sshd[101]: Failed password for invalid user admin from 203.0.113.9 port 2222 ssh2",
            "Jan 10 12:00:10 server sshd[102]: Failed password for root from 203.0.113.9 port 2223 ssh2",
            "Jan 10 12:00:20 server sshd[103]: Failed password for user1 from 203.0.113.9 port 2224 ssh2",
            "Jan 10 12:01:01 server sshd[104]: Failed password for user2 from 203.0.113.9 port 2225 ssh2",
            "Jan 10 12:01:20 server sshd[105]: Failed password for user3 from 203.0.113.9 port 2226 ssh2",
            "Jan 10 12:02:00 server sshd[106]: Failed password for user4 from 203.0.113.9 port 2227 ssh2",
            '203.0.113.9 - - [10/Jan/2026:12:03:00 +0000] "GET /login HTTP/1.1" 401 210 "-" "UA"',
            '203.0.113.9 - - [10/Jan/2026:12:03:05 +0000] "GET /login HTTP/1.1" 401 210 "-" "UA"',
            '10.0.0.5 - - [10/Jan/2026:12:04:00 +0000] "GET /admin HTTP/1.1" 403 210 "-" "UA"',
        ]
        sample_text = "\n".join(sample_lines) + "\n"

        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = os.path.join(temp_dir, "sample.log")
            out_path = os.path.join(temp_dir, "report.json")

            with open(log_path, "w", encoding="utf-8") as f:
                f.write(sample_text)

            cmd = [
                sys.executable,
                os.path.join(PROJECT_ROOT, "log_analyzer.py"),
                "--file",
                log_path,
                "--year",
                "2026",
                "--json",
                "--min-severity",
                "medium",
                "--out",
                out_path,
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, check=True)

            self.assertIn('"failed_login_bursts"', result.stdout)
            self.assertIn("Saved output to:", result.stdout)

            self.assertTrue(os.path.exists(out_path))
            with open(out_path, "r", encoding="utf-8") as f:
                file_data = json.load(f)

            self.assertGreaterEqual(len(file_data["failed_login_bursts"]), 1)
            self.assertEqual(len(file_data["repeated_access_patterns"]), 0)
            self.assertTrue(
                all(item["severity"] in ("medium", "high") for item in file_data["ip_anomalies"])
            )

    def test_cli_invalid_min_severity_fails(self):
        sample_line = (
            "Jan 10 12:00:01 server sshd[101]: Failed password for invalid user admin "
            "from 203.0.113.9 port 2222 ssh2\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = os.path.join(temp_dir, "sample.log")
            with open(log_path, "w", encoding="utf-8") as f:
                f.write(sample_line)

            cmd = [
                sys.executable,
                os.path.join(PROJECT_ROOT, "log_analyzer.py"),
                "--file",
                log_path,
                "--year",
                "2026",
                "--min-severity",
                "critical",
            ]

            result = subprocess.run(cmd, capture_output=True, text=True)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("invalid choice", result.stderr)
            self.assertIn("min-severity", result.stderr)


if __name__ == "__main__":
    unittest.main()
