# main.py

import json
import math
import requests
import webbrowser
import os
from collections import Counter
from datetime import datetime, timezone

from feature import enrich_features
from parser import parse_line, parse_waf_line
from aggregator import aggregate, aggregate_waf


N8N_WEBHOOK_URL = "http://192.168.5.80:30080/webhook-test/safe"
WAF_LOG_FILE = r"E:\BaiduSyncdisk\KnowledgeBase\LLM\Project\CC\Log\waf.log"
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
    print("—————————— 步骤 1: 解析 CC.log ——————————")
    entries = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                entry = parse_line(line)
                if entry: entries.append(entry)
    print(f"Total valid Access entries: {len(entries)}")

    print("Step 2: Aggregating & Enriching...")
    aggregated = aggregate(entries, WINDOW_SECONDS)
    enriched = [enrich_features(item) for item in aggregated]

    print("Step 3: Computing Global CC features...")
    cc_features = compute_global_features(entries, enriched)

    # ---------- 第二阶段：WAF Log 处理 ----------
    print("—————————— 步骤 2: 解析 WAF.log ——————————")
    waf_entries = []
    if os.path.exists(WAF_LOG_FILE):
        with open(WAF_LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                e = parse_waf_line(line)
                if e: waf_entries.append(e)
    else:
        print(f"⚠️ 未找到 WAF 日志文件: {WAF_LOG_FILE}")

    print(f"Total valid WAF entries: {len(waf_entries)}")

    print("Step 4: Computing WAF features...")
    waf_features = aggregate_waf(waf_entries)

    # ---------- 第三阶段：合并与发送 ----------
    print("—————————— 步骤 3: 发送给n8n ——————————")
    final_output = {
        "analysis_time": datetime.now(timezone.utc).isoformat(),
        "analysis_type": "hybrid_security_analysis",
        "features": {
            "cc_module": cc_features,  # 对应原有的 feature_payload
            "waf_module": waf_features  # 新增的 WAF 统计信息
        }
    }

    print(f"Payload size KB: {round(len(json.dumps(final_output)) / 1024, 2)}")
    print("Step 5: Sending to n8n...")

    try:
        # 发送请求
        r = requests.post(
            N8N_WEBHOOK_URL,
            json=final_output,
            timeout=30  # LLM 处理可能较慢，建议增加超时时间
        )

        if r.status_code == 200:
            # --- 关键点：不再只是 print text，而是处理 HTML ---
            html_content = r.text

            # 只有当返回内容看起来像 HTML 时才跳转
            if "<html>" in html_content.lower() or "<!doctype html>" in html_content.lower():
                file_path = os.path.abspath("temp_report.html")
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(html_content)

                print(f"✅ 报告分析完成，正在弹出浏览器: {file_path}")
                webbrowser.open(f"file://{file_path}")
            else:
                print("⚠️ n8n 返回了成功状态，但内容不包含 HTML 模板，请检查工作流。")
                print("Response:", html_content[:200])  # 打印前200字符排查
        else:
            print(f"❌ n8n 调用失败，状态码: {r.status_code}")
            print("错误信息:", r.text)

    except Exception as e:
        print(f"💥 请求过程中发生异常: {str(e)}")


    print("FINAL OUTPUT STRUCTURE:")
    print(json.dumps(final_output, indent=2))

    print("Done.")

if __name__ == "__main__":
    main()