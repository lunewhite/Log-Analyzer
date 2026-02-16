import argparse
import json
from datetime import datetime

from detectors import SuspiciousDetector
from parsers import LogParser
from reporting import filter_report_by_severity, format_report


class LogAnalyzer:
    def __init__(self, year: int | None = None):
        self.parser = LogParser(year=year)
        self.detector = SuspiciousDetector()

    def parse_line(self, line: str):
        return self.parser.parse_line(line)

    def parse_logs(self, text: str):
        return self.parser.parse_logs(text)

    def detect(self, events, failed_threshold=5, failed_window_min=10, repeat_threshold=20, repeat_window_min=5):
        return self.detector.detect(
            events,
            failed_threshold=failed_threshold,
            failed_window_min=failed_window_min,
            repeat_threshold=repeat_threshold,
            repeat_window_min=repeat_window_min,
        )


def main():
    parser = argparse.ArgumentParser(description="Log Analyzer for suspicious behavior")
    parser.add_argument("--file", required=True, help="Path to log file")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="Year for syslog lines without year")
    parser.add_argument("--failed-threshold", type=int, default=5)
    parser.add_argument("--failed-window", type=int, default=10)
    parser.add_argument("--repeat-threshold", type=int, default=20)
    parser.add_argument("--repeat-window", type=int, default=5)
    parser.add_argument("--json", action="store_true", help="Print report as JSON")
    parser.add_argument("--out", help="Optional output file path (txt or json)")
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="Show only findings at or above this severity"
    )


    args = parser.parse_args()

    with open(args.file, "r", encoding="utf-8") as f:
        text = f.read()

    analyzer = LogAnalyzer(year=args.year)
    events = analyzer.parse_logs(text)
    report = analyzer.detect(
        events,
        failed_threshold=args.failed_threshold,
        failed_window_min=args.failed_window,
        repeat_threshold=args.repeat_threshold,
        repeat_window_min=args.repeat_window,
    )
    report = filter_report_by_severity(report, args.min_severity)

    if args.json:
        output = json.dumps(report, indent=2)
    else:
        output = format_report(report)

    print(output)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(output + "\n")
        print(f"\nSaved output to: {args.out}")


if __name__ == "__main__":
    main()

