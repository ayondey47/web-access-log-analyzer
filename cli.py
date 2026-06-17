"""Command-line interface for the web access-log analyzer.

Usage:
    python cli.py sample_data/access.log
    python cli.py /var/log/nginx/access.log --top 10 --scanner-threshold 20
"""

from __future__ import annotations

import argparse

from weblog import analyze


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Summarize an Apache/Nginx access log and flag scanners."
    )
    parser.add_argument("log_path", help="Path to a combined-format access log")
    parser.add_argument("--top", type=int, default=5, help="How many top paths/IPs to show")
    parser.add_argument("--scanner-threshold", type=int, default=10,
                        help="404 count from one IP that flags a scanner")
    args = parser.parse_args(argv)

    try:
        with open(args.log_path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        print(f"File not found: {args.log_path}")
        return 2

    report = analyze(lines, top_n=args.top, scanner_404_threshold=args.scanner_threshold)
    print(report.summary())
    return 1 if report.scanner_ips else 0


if __name__ == "__main__":
    raise SystemExit(main())
