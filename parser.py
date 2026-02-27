# parser.py

import re
from datetime import datetime
from typing import Optional
from models import LogEntry

LOG_PATTERN = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+).*?'
    r'\[(?P<time>.*?)\].*?'
    r'"(?P<method>GET|POST|PUT|DELETE|HEAD) (?P<path>.*?) HTTP/.*?" '
    r'(?P<status>\d{3}).*?'
    r'"(?P<referer>.*?)" '
    r'"(?P<ua>.*?)".*?'
    r'"(?P<resp_time>\d+\.\d+)"'
)

def parse_line(line: str) -> Optional[LogEntry]:
    match = LOG_PATTERN.search(line)
    if not match:
        return None

    time_str = match.group("time")
    timestamp = datetime.strptime(time_str, "%d/%b/%Y:%H:%M:%S %z")

    return LogEntry(
        ip=match.group("ip"),
        timestamp=timestamp,
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
        user_agent=match.group("ua"),
        response_time=float(match.group("resp_time")),
    )