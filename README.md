# Web Access Log Analyzer

[![tests](https://github.com/ayondey47/web-access-log-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/ayondey47/web-access-log-analyzer/actions/workflows/tests.yml)

A dependency-free analyzer for **Apache / Nginx access logs** (the standard
"combined" format). It turns a raw log into the summary a web admin or analyst
actually wants — and flags probable **scanners**.

Reports:

- Total / parsed requests, unique client IPs, total bytes served
- Status-code distribution and **error rate** (4xx/5xx)
- Top requested paths and top client IPs
- **Scanner / probing detection** — client IPs generating an unusual number of
  404s, the fingerprint of vulnerability scanning or content discovery

## Install

Python 3.10+ standard library only.

```bash
git clone https://github.com/ayondey47/web-access-log-analyzer.git
cd web-access-log-analyzer
```

## Usage

```bash
python cli.py sample_data/access.log
python cli.py /var/log/nginx/access.log --top 10 --scanner-threshold 20
```

```
$ python cli.py sample_data/access.log
Requests: 325 parsed / 325 lines
Unique IPs: 9   Bytes served: 603,997
Error rate (4xx/5xx): 20.3%

Status codes: 200=239, 301=20, 404=57, 500=9

Top paths:
      47  /static/app.js
      ...

Possible scanners (high 404 count):
  ! 45.155.205.99 -> 25 not-found requests
```

Exit code is `1` when a scanner is flagged. (The `45.155.205.99` line in the
sample is a simulated `sqlmap` scan against `/wp-admin/*` paths.)

## Library use

```python
from weblog import analyze, parse_line

report = analyze(open("access.log"))
report.error_rate
report.top_ips           # [(ip, count), ...]
report.scanner_ips       # [(ip, 404_count), ...]

entry = parse_line(log_line)   # -> LogEntry(ip, method, path, status, size, user_agent)
```

## Tests

```bash
python -m pytest
```

10 tests cover combined-format parsing (including `-` sizes and malformed
lines), traffic counts, error rate, top paths/IPs, scanner detection and its
threshold, and blank-line handling.

## License

MIT — see [LICENSE](LICENSE).
