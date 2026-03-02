# report_builder.py

import json
from datetime import datetime
from collections import Counter
from urllib.parse import urlparse
from metrics import (
    calculate_fake_domains,
    calculate_avg_response_time
)

# =========================
# 1️⃣ 主入口
# =========================

def build_report_json(cc_features, waf_features, waf_entries):

    summary = build_summary(cc_features, waf_features, waf_entries)

    final_output = {
        "contract_version": "1.0",
        "report_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),

        "summary": summary,

        "status_pie_url": waf_features.get("summary_pie_url", ""),
        "status_bar_url": waf_features.get("detail_bar_url", ""),

        "rule_table_html": build_rule_table_html(waf_entries),
        "top_ip_html": build_top_ip_html(waf_features),
        "fake_domain_html": build_fake_domain_html(waf_entries),

        # 由 LLM 填充
        "report_title": "",
        "risk_message": "",
        "waf_rules": ""
    }

    return final_output


# =========================
# 2️⃣ Summary 构建
# =========================

def build_summary(cc_features, waf_features, waf_entries):

    # =========================
    # 基础统计
    # =========================

    total_requests = cc_features.get("traffic_summary", {}).get("total_requests", 0)
    abnormal_ips = cc_features.get("risk_metrics", {}).get("suspicious_ip_count", 0)

    waf_total_events = waf_features.get("waf_total_events", 0)

    status_distribution = waf_features.get("status_distribution", {})
    blocked_requests = sum(
        v for k, v in status_distribution.items()
        if str(k) in ["403", "417", "418"]
    )

    affected_hosts = len(
        set(e.get("host") for e in waf_entries if e.get("host"))
    )

    abnormal_params = len(
        set(e.get("rule_id") for e in waf_entries if e.get("rule_id"))
    )

    # =========================
    # 新增指标（统一走 metrics）
    # =========================

    fake_domains = calculate_fake_domains(waf_entries)

    avg_response_time = calculate_avg_response_time(waf_entries)

    return {
        "total_requests": total_requests,
        "abnormal_ips": abnormal_ips,
        "fake_domains": fake_domains,
        "avg_response_time": avg_response_time,
        "waf_triggers": waf_total_events,
        "blocked_requests": blocked_requests,
        "affected_hosts": affected_hosts,
        "abnormal_params": abnormal_params
    }


# =========================
# 3️⃣ Rule 表格 HTML
# =========================

def build_rule_table_html(waf_entries):

    rule_counter = Counter([e.get("rule_id") for e in waf_entries if e.get("rule_id")])
    total = sum(rule_counter.values())

    rows = []

    for rule_id, count in rule_counter.most_common(5):

        rate = round(count / total * 100, 2) if total else 0

        if rate > 50:
            level = "critical"
        elif rate > 20:
            level = "high"
        else:
            level = "medium"

        row = f"""
        <tr>
            <td>{rule_id}</td>
            <td>Rule {rule_id}</td>
            <td>{count}</td>
            <td>
                <div class="progress">
                    <div class="progress-inner" style="width:{rate}%"></div>
                </div>
                {rate}%
            </td>
            <td><span class="tag {level}">{level.upper()}</span></td>
        </tr>
        """

        rows.append(row)

    return "\n".join(rows)


# =========================
# 4️⃣ Top IP HTML
# =========================

def build_top_ip_html(waf_features):

    top_ips = waf_features.get("top_attack_ips", [])

    rows = []
    for item in top_ips:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            ip, count = item
            rows.append(f"<li>{ip} | 攻击次数: {count}</li>")

    return "<ul>" + "".join(rows) + "</ul>" if rows else "<ul><li>无数据</li></ul>"


# =========================
# 5️⃣ Fake Domain HTML
# =========================

def build_fake_domain_html(waf_entries):

    counter = Counter()

    for e in waf_entries:
        referer = e.get("referer")
        if referer and referer.startswith("http"):
            try:
                domain = urlparse(e.referer).netloc
                if domain:
                    counter[domain] += 1
            except:
                continue

    rows = []
    for domain, count in counter.most_common(5):
        rows.append(f"<li>{domain} | {count}</li>")

    return "<ul>" + "".join(rows) + "</ul>" if rows else "<ul><li>无数据</li></ul>"


def count_fake_domains(waf_entries):

    counter = Counter()

    for e in waf_entries:
        if hasattr(e, "referer") and e.referer and e.referer.startswith("http"):
            try:
                domain = urlparse(e.referer).netloc
                if domain:
                    counter[domain] += 1
            except:
                continue

    return len(counter)