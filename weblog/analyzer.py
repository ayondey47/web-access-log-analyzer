"""Apache/Nginx access-log parsing and analysis — pure functions, no I/O.

Parses the standard "combined" log format and turns a raw access log into the
summary a web admin or analyst actually wants: traffic volume, status-code
distribution, top client IPs and requested paths, total bytes served, and a
**scanner / probing** signal — client IPs generating an unusual number of 404s,
the fingerprint of vulnerability scanning or content discovery.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

# Combined log format:
# IP - - [time] "METHOD /path HTTP/1.1" status size "referer" "user-agent"
_LINE = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


@dataclass
class LogEntry:
    """One parsed access-log line."""

    ip: str
    method: str
    path: str
    status: int
    size: int
    user_agent: str = ""


def parse_line(line: str) -> LogEntry | None:
    """Parse a single combined-format line, or None if it doesn't match."""
    m = _LINE.match(line.strip())
    if not m:
        return None
    size = m.group("size")
    return LogEntry(
        ip=m.group("ip"),
        method=m.group("method"),
        path=m.group("path"),
        status=int(m.group("status")),
        size=0 if size == "-" else int(size),
        user_agent=m.group("ua") or "",
    )


@dataclass
class AccessReport:
    """Aggregate analysis of an access log."""

    total_requests: int
    parsed: int
    unique_ips: int
    total_bytes: int
    status_counts: dict[int, int]
    top_paths: list[tuple[str, int]]
    top_ips: list[tuple[str, int]]
    scanner_ips: list[tuple[str, int]] = field(default_factory=list)  # (ip, 404 count)

    @property
    def error_rate(self) -> float:
        errors = sum(c for s, c in self.status_counts.items() if s >= 400)
        return errors / self.parsed if self.parsed else 0.0

    def summary(self) -> str:
        lines = [
            f"Requests: {self.parsed} parsed / {self.total_requests} lines",
            f"Unique IPs: {self.unique_ips}   Bytes served: {self.total_bytes:,}",
            f"Error rate (4xx/5xx): {self.error_rate:.1%}",
            "",
            "Status codes: " + ", ".join(
                f"{s}={c}" for s, c in sorted(self.status_counts.items())),
            "",
            "Top paths:",
        ]
        for path, count in self.top_paths:
            lines.append(f"  {count:>6}  {path}")
        lines.append("\nTop client IPs:")
        for ip, count in self.top_ips:
            lines.append(f"  {count:>6}  {ip}")
        if self.scanner_ips:
            lines.append("\nPossible scanners (high 404 count):")
            for ip, count in self.scanner_ips:
                lines.append(f"  ! {ip} -> {count} not-found requests")
        return "\n".join(lines)


def analyze(lines, top_n: int = 5, scanner_404_threshold: int = 10) -> AccessReport:
    """Parse and summarize an access log."""
    entries: list[LogEntry] = []
    total = 0
    for line in lines:
        if not line.strip():
            continue
        total += 1
        entry = parse_line(line)
        if entry:
            entries.append(entry)

    status_counts = Counter(e.status for e in entries)
    path_counts = Counter(e.path for e in entries)
    ip_counts = Counter(e.ip for e in entries)
    not_found = Counter(e.ip for e in entries if e.status == 404)

    scanners = sorted(
        ((ip, c) for ip, c in not_found.items() if c >= scanner_404_threshold),
        key=lambda x: x[1], reverse=True,
    )

    return AccessReport(
        total_requests=total,
        parsed=len(entries),
        unique_ips=len(ip_counts),
        total_bytes=sum(e.size for e in entries),
        status_counts=dict(status_counts),
        top_paths=path_counts.most_common(top_n),
        top_ips=ip_counts.most_common(top_n),
        scanner_ips=scanners,
    )
