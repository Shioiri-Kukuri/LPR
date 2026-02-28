# main.py

import json
import requests
import math
from collections import Counter
from datetime import datetime, timezone

from parser import parse_line
from aggregator import aggregate
from feature import enrich_features


N8N_WEBHOOK_URL = "http://192.168.5.80:30080/webhook-test/safe"
LOG_FILE = r"E:\BaiduSyncdisk\KnowledgeBase\LLM\Project\CC\Log\cc.access.log"
WINDOW_SECONDS = 1


# ---------------------------
# 工具函数
# ---------------------------

def entropy(counter):
    total = sum(counter.values())
    if total == 0:
        return 0
    ent = 0
    for v in counter.values():
        p = v / total
        ent -= p * math.log2(p)
    return round(ent, 4)


# ---------------------------
# 全局特征计算
# ---------------------------

def compute_global_features(entries, enriched):
    total_requests = len(entries)

    ip_counter = Counter([e.ip for e in entries])
    ua_counter = Counter([e.user_agent for e in entries])
    path_counter = Counter([e.path for e in entries])
    method_counter = Counter([e.method for e in entries])

    unique_ips = len(ip_counter)
    unique_ua = len(ua_counter)

    top_10_ips = ip_counter.most_common(10)
    top_10_paths = path_counter.most_common(5)

    top_10_ratio = sum([x[1] for x in top_10_ips]) / total_requests

    suspicious = [x for x in enriched if x["suspicion_score"] > 0.5]

    return {
        "traffic_summary": {
            "total_requests": total_requests,
            "unique_ips": unique_ips,
            "unique_user_agents": unique_ua,
            "window_seconds": WINDOW_SECONDS
        },
        "concentration_metrics": {
            "top_10_ip_ratio": round(top_10_ratio, 4),
            "max_single_ip_requests": top_10_ips[0][1] if top_10_ips else 0,
            "ip_entropy": entropy(ip_counter),
            "ua_entropy": entropy(ua_counter),
            "path_entropy": entropy(path_counter)
        },
        "behavior_metrics": {
            "top_paths": top_10_paths,
            "get_ratio": round(method_counter.get("GET", 0) / total_requests, 4)
        },
        "risk_metrics": {
            "suspicious_ip_count": len(suspicious),
            "suspicious_ratio": round(len(suspicious) / unique_ips, 4) if unique_ips else 0,
            "top_5_suspicious_samples": suspicious[:5]
        }
    }


# ---------------------------
# 主流程
# ---------------------------

def main():
    print("Step 1: Reading log...")

    entries = []

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            entry = parse_line(line)
            if entry:
                entries.append(entry)

    print("Total valid entries:", len(entries))

    print("Step 2: Aggregating...")
    aggregated = aggregate(entries, WINDOW_SECONDS)

    print("Step 3: Enriching...")
    enriched = [enrich_features(item) for item in aggregated]

    print("Step 4: Computing global features...")
    feature_payload = compute_global_features(entries, enriched)

    final_output = {
        "analysis_time": datetime.now(timezone.utc).isoformat(),
        "analysis_type": "cc_detection",
        "features": feature_payload
    }

    payload_str = json.dumps(final_output)
    print("Payload size KB:", round(len(payload_str) / 1024, 2))

    print("Step 5: Sending to n8n...")

    try:
        r = requests.post(
            N8N_WEBHOOK_URL,
            json=final_output,
            timeout=10
        )
        print("Status code:", r.status_code)
        print("Response text:", r.text)

    except Exception as e:
        print("Request failed:", str(e))


    print("FINAL OUTPUT STRUCTURE:")
    print(json.dumps(final_output, indent=2))

    print("Done.")

if __name__ == "__main__":
    main()