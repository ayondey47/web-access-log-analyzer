"""Analyze Apache/Nginx access logs: traffic stats and scanner detection."""

from .analyzer import (
    parse_line,
    analyze,
    LogEntry,
    AccessReport,
)

__all__ = ["parse_line", "analyze", "LogEntry", "AccessReport"]
__version__ = "1.0.0"
