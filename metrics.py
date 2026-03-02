# metrics.py

ALLOWED_HOSTS = {
    "api.xxx.com",
    "www.xxx.com",
    "admin.xxx.com"
}

def calculate_fake_domains(logs: list) -> int:
    """
    统计伪造域名访问次数

    :param logs: 日志列表
    :return: 伪造域名访问总数
    """
    fake_count = 0

    for record in logs:
        host = record.get("host")

        if not host:
            continue

        if host not in ALLOWED_HOSTS:
            fake_count += 1

    return fake_count

def calculate_avg_response_time(logs: list) -> float:
    """
    计算平均响应时间（毫秒）

    :param logs: 日志列表
    :return: 平均响应时间
    """
    total_time = 0
    count = 0

    for record in logs:
        response_time = record.get("response_time")

        if response_time is None:
            continue

        total_time += float(response_time)
        count += 1

    if count == 0:
        return 0.0

    return round(total_time / count, 2)