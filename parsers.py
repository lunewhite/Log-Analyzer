import re
from datetime import datetime

from models import LogEvent


class LogParser:
    AUTH_FAIL_RE = re.compile(
        r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d).*?"
        r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    )
    AUTH_OK_RE = re.compile(
        r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d).*?"
        r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    )
    WEB_RE = re.compile(
        r'^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
        r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+\S+"\s+(?P<status>\d{3})'
    )

    MONTHS = {
        "Jan": 1,
        "Feb": 2,
        "Mar": 3,
        "Apr": 4,
        "May": 5,
        "Jun": 6,
        "Jul": 7,
        "Aug": 8,
        "Sep": 9,
        "Oct": 10,
        "Nov": 11,
        "Dec": 12,
    }

    def __init__(self, year: int | None = None):
        self.year = year or datetime.now().year

    def _parse_auth_ts(self, month: str, day: str, hms: str):
        try:
            h, m, s = map(int, hms.split(":"))
            return datetime(self.year, self.MONTHS[month], int(day), h, m, s)
        except Exception:
            return None

    def _parse_web_ts(self, ts: str):
        try:
            return datetime.strptime(ts.split()[0], "%d/%b/%Y:%H:%M:%S")
        except Exception:
            return None

    def parse_line(self, line: str):
        line = line.strip()
        if not line:
            return None

        match = self.AUTH_FAIL_RE.search(line)
        if match:
            return LogEvent(
                timestamp=self._parse_auth_ts(match["month"], match["day"], match["time"]),
                ip=match["ip"],
                user=match["user"],
                action="login",
                status="failed",
                resource="ssh",
                raw=line,
            )

        match = self.AUTH_OK_RE.search(line)
        if match:
            return LogEvent(
                timestamp=self._parse_auth_ts(match["month"], match["day"], match["time"]),
                ip=match["ip"],
                user=match["user"],
                action="login",
                status="success",
                resource="ssh",
                raw=line,
            )

        match = self.WEB_RE.search(line)
        if match:
            action = "web_login" if match["path"].lower().startswith("/login") else "request"
            return LogEvent(
                timestamp=self._parse_web_ts(match["ts"]),
                ip=match["ip"],
                user=None,
                action=action,
                status=match["status"],
                resource=match["path"],
                raw=line,
            )

        return None

    def parse_logs(self, text: str):
        events = []
        for line in text.splitlines():
            event = self.parse_line(line)
            if event:
                events.append(event)
        return events
