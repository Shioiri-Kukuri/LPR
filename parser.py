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

def parse_cc_line(line: str) -> Optional[LogEntry]:
    try:
        # 1️⃣ 基础字段（IP）
        ip = line.split()[0]

        # 2️⃣ 时间
        time_match = re.search(r'\[(.*?)\]', line)
        if not time_match:
            return None
        time_str = time_match.group(1)
        timestamp = datetime.strptime(time_str, "%d/%b/%Y:%H:%M:%S %z")

        # 3️⃣ 使用双引号分割（你的日志是强双引号结构）
        parts = line.split('"')

        # parts结构示例（关键索引）：
        # [0]  前半段
        # [1]  host
        # [3]  "GET /xxx HTTP/1.1"
        # [5]  referer
        # [7]  user-agent
        # ...
        # [-6] request_time
        # [-4] upstream_time

        # 4️⃣ 请求行
        request_part = parts[3]
        request_items = request_part.split()
        if len(request_items) < 2:
            return None

        method = request_items[0]
        path = request_items[1]

        # 5️⃣ 状态码
        # 状态码在 request 之后的未被引号包裹区域
        status_match = re.search(r'"(?:GET|POST|PUT|DELETE|HEAD).*?" (\d{3})', line)
        if not status_match:
            return None
        status = int(status_match.group(1))

        # 6️⃣ referer & ua
        referer = parts[5] if len(parts) > 5 else ""
        ua = parts[7] if len(parts) > 7 else ""

        # 7️⃣ request_time（核心修复）
        # 倒数第6个字段是 request_time（基于你当前日志格式）
        request_time = float(parts[-6])

        # 防御性校验（避免误抓端口或异常值）
        if request_time < 0 or request_time > 60:
            return None

        return LogEntry(
            ip=ip,
            timestamp=timestamp,
            method=method,
            path=path,
            status=status,
            user_agent=ua,
            response_time=request_time,
            referer=referer,
        )

    except Exception as e:
        print("Parse error:", e)
        print("Line:", line)
        return None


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