# feature.py

def enrich_features(data: dict) -> dict:
    request_count = data["request_count"]
    time_span = data["time_span_seconds"]

    qps = request_count if time_span <= 1 else request_count / time_span

    if request_count > 5 and time_span < 2:
        suspicion_score = 0.8
    else:
        suspicion_score = 0.2

    data["qps"] = round(qps, 2)
    data["suspicion_score"] = suspicion_score

    return data