# aggregator.py

from collections import defaultdict
from typing import List, Dict
from datetime import timedelta

def aggregate(entries: List, window_seconds: int = 1) -> List[dict]:
    buckets = defaultdict(list)

    for entry in entries:
        window_key = int(entry.timestamp.timestamp() // window_seconds)
        key = (entry.ip, window_key)
        buckets[key].append(entry)

    results = []

    for (ip, _), logs in buckets.items():
        request_count = len(logs)
        unique_urls = len(set(log.path for log in logs))
        status_dist = {}
        total_resp_time = 0.0

        timestamps = [log.timestamp for log in logs]

        for log in logs:
            status_dist[str(log.status)] = status_dist.get(str(log.status), 0) + 1
            total_resp_time += log.response_time

        time_span = (max(timestamps) - min(timestamps)).total_seconds()

        results.append({
            "ip": ip,
            "request_count": request_count,
            "unique_url_count": unique_urls,
            "status_distribution": status_dist,
            "avg_response_time": round(total_resp_time / request_count, 4),
            "time_span_seconds": round(time_span, 4),
            "user_agent": logs[0].user_agent
        })

    return results