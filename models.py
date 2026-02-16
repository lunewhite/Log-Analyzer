from dataclasses import dataclass
from datetime import datetime


@dataclass
class LogEvent:
    timestamp: datetime | None
    ip: str | None
    user: str | None
    action: str
    status: str | None
    resource: str | None
    raw: str
