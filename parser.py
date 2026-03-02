# parser.py

import re
import json
from collections import Counter
from typing import Optional
from models import LogEntry
from datetime import datetime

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
        referer=match.group("referer"),
    )


def parse_waf_line(line):
    try:
        data = json.loads(line)
        tx = data.get("transaction", {})
        req = tx.get("request", {})
        res = tx.get("response", {})
        msg = tx.get("messages", [{}])[0]  # 提取第一个关键告警

        return {
            "client_ip": tx.get("client_ip"),
            "timestamp": tx.get("time_stamp"),
            "host": req.get("hostname"),
            "uri": req.get("uri"),
            "method": req.get("method"),
            "status": res.get("http_code"),
            "rule_msg": msg.get("message"),
            "rule_id": msg.get("details", {}).get("ruleId"),
            "ua": req.get("headers", {}).get("User-Agent")
        }
    except Exception:
        return None

def build_fake_domain_html(entries):
    from urllib.parse import urlparse
    domains = []

    for e in entries:
        if e.referer and e.referer.startswith("http"):
            domain = urlparse(e.referer).netloc
            domains.append(domain)

    counter = Counter(domains)

    rows = []
    for domain, count in counter.most_common(5):
        rows.append(f"<li>{domain} | {count}</li>")

    return "<ul>" + "".join(rows) + "</ul>"