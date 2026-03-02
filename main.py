# main.py

import json
import math
import requests
import webbrowser
import os
import urllib.parse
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

def generate_security_dashboard(status_counts):
    base_url = "https://quickchart.io/chart?c="
    str_counts = {str(k): v for k, v in status_counts.items() if v > 0}

    if not str_counts:
        return {"summary_pie_url": "", "detail_bar_url": ""}

    # --- 1. 大盘饼图  ---
    biz_val = sum(v for k, v in str_counts.items() if k in ["200", "301", "302", "307"])
    sec_val = sum(v for k, v in str_counts.items() if k in ["403", "417", "418"])
    err_val = sum(v for k, v in str_counts.items() if k not in ["200", "301", "302", "307", "403", "417", "418"])

    pie_config = {
        "type": "pie",
        "data": {
            "labels": ["正常业务", "系统异常", "安全拦截"],
            "datasets": [{
                "data": [biz_val, err_val, sec_val],
                "backgroundColor": ["#3b82f6", "#f59e0b", "#ef4444"]
            }]
        },
        "options": {
            "title": {"display": True, "text": "流量组成概览", "fontColor": "#8b949e"},
            "legend": {"position": "bottom", "labels": {"fontColor": "#9ca3af"}}
        }
    }

    # --- 2. 状态码条形图  ---
    sorted_items = sorted(str_counts.items(), key=lambda x: x[1], reverse=True)
    bar_labels = [x[0] for x in sorted_items]
    bar_values = [x[1] for x in sorted_items]

    bar_colors = []
    for label in bar_labels:
        if label in ["200", "301", "302", "307"]:
            bar_colors.append("#3b82f6")
        elif label in ["403", "417", "418"]:
            bar_colors.append("#ef4444")
        else:
            bar_colors.append("#f59e0b")

    bar_config = {
        "type": "horizontalBar",
        "data": {
            "labels": bar_labels,
            "datasets": [{
                "data": bar_values,
                "backgroundColor": bar_colors
            }]
        },
        "options": {
            "title": {"display": True, "text": "状态码明细", "fontColor": "#8b949e"},
            "legend": {"display": False},
            "scales": {
                "xAxes": [{
                    "type": "logarithmic",
                    "ticks": {
                        "beginAtZero": True,
                        "fontColor": "#6e7681",
                        "min": 1  # 对数轴必须从 1 开始
                    },
                    "gridLines": {"color": "rgba(255,255,255,0.05)"}
                }],
                "yAxes": [{"ticks": {"fontColor": "#9ca3af"}}]
            }
        }
    }

    total_val = biz_val + sec_val + err_val
    return {
        "summary_pie_url": base_url + urllib.parse.quote(json.dumps(pie_config)),
        "detail_bar_url": base_url + urllib.parse.quote(json.dumps(bar_config)),
        "interception_rate": f"{(sec_val / total_val * 100):.2f}%" if total_val > 0 else "0%"
    }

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

    # --- 新增：在这里生成图表 URL ---
    # 假设 waf_features['status_distribution'] 存储了 Counter 对象
    print("Step 5: 生成双维度仪表盘图表")
    status_counts = waf_features.get('status_distribution', {})

    # 调用新的双图生成函数
    dashboard_assets = generate_security_dashboard(status_counts)

    print("Step 6: 将图表资产合并进 waf_features")
    # 包含了 summary_pie_url, detail_bar_url, interception_rate
    waf_features.update(dashboard_assets)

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
    print("Step 7: Sending to n8n...")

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
                print("n8n 返回了成功状态，但内容不包含 HTML 模板，请检查工作流。")
                print("Response:", html_content[:200])  # 打印前200字符排查
        else:
            print(f"n8n 调用失败，状态码: {r.status_code}")
            print("错误信息:", r.text)

    except Exception as e:
        print(f"请求过程中发生异常: {str(e)}")


    print("FINAL OUTPUT STRUCTURE:")
    print(json.dumps(final_output, indent=2))

    print("Done.")

if __name__ == "__main__":
    main()