CC日志聚合分析程序设计说明（V1.0 - MVP）
1. 项目目标

构建一个轻量级 Python 程序，实现：
解析 CC 安全日志
基于 IP 做时间窗口聚合
统计核心行为特征
输出结构化 JSON 数据
为后续 LLM 分析提供输入数据
本版本强调：
结构清晰
易扩展
可快速上线
不做复杂优化

2. 系统整体架构
cc.log
        ↓
Log Parser
        ↓
Aggregator (按IP+时间窗口)
        ↓
Feature Extractor
        ↓
JSON 输出

3. 模块设计
3.1 项目目录结构
cc_analyzer/
│
├── main.py
├── parser.py
├── aggregator.py
├── feature.py
├── models.py
└── config.py
4. 核心模块设计
4.1 parser.py
职责
读取日志文件
解析每一行
转换为结构化对象
输入
日志文件
输出
LogEntry(
    ip: str,
    timestamp: datetime,
    method: str,
    path: str,
    status: int,
    user_agent: str,
    response_time: float
)
接口定义
def parse_line(line: str) -> Optional[LogEntry]
4.2 models.py
定义数据结构
@dataclass
class LogEntry:
    ip: str
    timestamp: datetime
    method: str
    path: str
    status: int
    user_agent: str
    response_time: float
4.3 aggregator.py
职责
基于时间窗口做聚合。
第一版实现：
固定时间窗口（例如 1 秒）
按 IP 聚合
聚合维度
请求总数
不同URL数量
状态码分布
平均响应时间
时间跨度
User-Agent

数据结构
{
    "ip": "1.1.1.1",
    "request_count": 10,
    "unique_url_count": 5,
    "status_distribution": {
        "200": 8,
        "404": 2
    },
    "avg_response_time": 0.123,
    "time_span_seconds": 1.02,
    "user_agent": "Mozilla/5.0 ..."
}
接口定义
def aggregate(entries: List[LogEntry], window_seconds: int = 1) -> List[dict]

4.4 feature.py
职责
对聚合结果做简单特征增强。
QPS计算
可疑评分
可疑评分规则
if request_count > 5 and time_span_seconds < 2:
    suspicion_score = 0.8
else:
    suspicion_score = 0.2
接口定义
def enrich_features(aggregated_data: dict) -> dict

输出示例：

{
  "ip": "49.85.104.124",
  "request_count": 6,
  "unique_url_count": 6,
  "qps": 6,
  "status_distribution": {"200": 6},
  "avg_response_time": 0.12,
  "time_span_seconds": 1.0,
  "suspicion_score": 0.82
}
5. 主程序流程
main.py
执行流程
1. 读取日志文件
2. 逐行解析
3. 存入内存列表
4. 调用aggregate()
5. 调用enrich_features()
6. 输出JSON
CLI 设计
python main.py --log access.log --window 1 --output result.json
6. 对外接口设计（为LLM准备）
Webhook推送给LLM
输出json格式：

{
  "analysis_time": "2026-02-10T00:05:12",
  "window_seconds": 1,
  "total_ips": 12,
  "suspicious_ips": [
      { ...聚合结果... },
      { ... }
  ]
}






8. 第一版目标边界
本版本不做：
实时封禁
机器学习模型
分布式
多节点协同
异常模式自动学习
只做一件事：
把原始日志变成结构化攻击画像。

9. 日志片段
49.85.104.124 - - [10/Feb/2026:00:05:02 +0800] "yc1415.cn" "GET /boot.js HTTP/1.1" 200 1501 "https://yc1415.cn/install.html?channel=81&logintype=1&__rnd__=ZOOa" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1" "HIT" "-" "-" "-" "-" "0.000" "443" "-"
49.85.104.124 - - [10/Feb/2026:00:05:02 +0800] "yc1415.cn" "GET /install.html?channel=81&logintype=1&__rnd__=cBK7 HTTP/1.1" 200 4416 "https://yc1415.cn/install.html?channel=81&logintype=1&__rnd__=ZOOa" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1" "-" "-" "43.139.239.252:443" "200" "0.131" "0.131" "443" "-"
49.85.104.124 - - [10/Feb/2026:00:05:02 +0800] "yc1415.cn" "GET /installbtn.png HTTP/1.1" 200 2043 "https://yc1415.cn/install.html?channel=81&logintype=1&__rnd__=cBK7" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1" "HIT" "-" "-" "-" "-" "0.000" "443" "-"
49.85.104.124 - - [10/Feb/2026:00:05:02 +0800] "yc1415.cn" "GET /manifest/81/installmanifest.json HTTP/1.1" 200 606 "https://yc1415.cn/install.html?channel=81&logintype=1&__rnd__=cBK7" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1" "-" "-" "43.139.239.252:443" "200" "0.091" "0.091" "443" "-"
49.85.104.124 - - [10/Feb/2026:00:05:02 +0800] "yc1415.cn" "GET /channel_change_img/81/splash.png?t=1770653102215 HTTP/1.1" 200 478406 "https://yc1415.cn/install.html?channel=81&logintype=1&__rnd__=cBK7" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1" "MISS" "-" "43.139.239.252:443" "200" "0.483" "0.483" "443" "-"
49.85.104.124 - - [10/Feb/2026:00:05:02 +0800] "yc1415.cn" "GET /service-worker.js HTTP/1.1" 200 516 "https://yc1415.cn/" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1" "HIT" "-" "-" "-" "-" "0.000" "443" "-"
106.224.166.198 - - [10/Feb/2026:00:05:11 +0800] "yc1415.cn" "GET /index.html?channel=58&logintype=1&__rnd__=OnnH HTTP/1.1" 200 2351 "https://yc1415.cn/index.html?channel=58&logintype=1" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1" "-" "-" "43.139.239.252:443" "200" "0.093" "0.094" "443" "-"
106.224.166.198 - - [10/Feb/2026:00:05:11 +0800] "yc1415.cn" "GET /index.html?channel=58&logintype=1&__rnd__=4Mjx HTTP/1.1" 200 2351 "https://yc1415.cn/index.html?channel=58&logintype=1&__rnd__=OnnH" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1" "-" "-" "43.139.239.252:443" "200" "0.095" "0.095" "443" "-"
106.224.166.198 - - [10/Feb/2026:00:05:11 +0800] "yc1415.cn" "GET /M_ChannelApkUrlCFG.json?rand=0.6758608092183561 HTTP/1.1" 200 4330 "https://yc1415.cn/index.html?channel=58&logintype=1&__rnd__=OnnH" "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1" "-" "-" "43.139.239.252:443" "200" "0.163" "0.163" "443" "-"
