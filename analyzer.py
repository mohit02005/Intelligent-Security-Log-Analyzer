#!/usr/bin/env python3

"""
Intelligent Security Log Analyzer
Detects repeated SSH login failures and successful logins.
"""

import argparse
import re
import ipaddress
from pathlib import Path
from collections import Counter, defaultdict


FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<ip>\S+)"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (?P<username>\S+) "
    r"from (?P<ip>\S+)"
)


def valid_ip(address):
    """Check whether an address is a valid IPv4 or IPv6 address."""
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return None


def analyze_logs(log_file, threshold):
    """Read logs and collect authentication events."""

    failed_attempts = Counter()
    successful_logins = Counter()
    failed_users = defaultdict(set)
    total_lines = 0

    with log_file.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            total_lines += 1

            failed_match = FAILED_PATTERN.search(line)
            success_match = SUCCESS_PATTERN.search(line)

            if failed_match:
                ip = valid_ip(failed_match.group("ip"))

                if ip:
                    username = failed_match.group("username")
                    failed_attempts[ip] += 1
                    failed_users[ip].add(username)

            elif success_match:
                ip = valid_ip(success_match.group("ip"))

                if ip:
                    successful_logins[ip] += 1

    suspicious_ips = {
        ip: count
        for ip, count in failed_attempts.items()
        if count >= threshold
    }

    return {
        "total_lines": total_lines,
        "failed_attempts": failed_attempts,
        "successful_logins": successful_logins,
        "failed_users": failed_users,
        "suspicious_ips": suspicious_ips,
    }


def create_report(results, threshold):
    """Format the analysis results as a readable report."""

    report = []

    report.append("=" * 55)
    report.append("       INTELLIGENT SECURITY LOG ANALYZER")
    report.append("=" * 55)

    report.append(f"\nTotal log entries analyzed: {results['total_lines']}")

    report.append(
        f"Total failed login attempts: "
        f"{sum(results['failed_attempts'].values())}"
    )

    report.append(
        f"Total successful logins: "
        f"{sum(results['successful_logins'].values())}"
    )

    report.append("\n--- Failed Login Attempts ---")

    for ip, count in results["failed_attempts"].most_common():
        report.append(f"{ip}: {count} failed attempts")

    report.append("\n--- Successful Logins ---")

    for ip, count in results["successful_logins"].most_common():
        report.append(f"{ip}: {count} successful logins")

    report.append(
        f"\n--- Suspicious IP Addresses "
        f"({threshold}+ failed attempts) ---"
    )

    if results["suspicious_ips"]:
        for ip, count in results["suspicious_ips"].items():
            users = ", ".join(sorted(results["failed_users"][ip]))

            report.append(f"[ALERT] {ip}")
            report.append(f"        Failed attempts: {count}")
            report.append(f"        Targeted usernames: {users}")
    else:
        report.append("No IP addresses met the alert threshold.")

    report.append("\n" + "=" * 55)
    report.append("Analysis completed.")
    report.append("=" * 55)

    return "\n".join(report)


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Linux authentication logs for suspicious activity."
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default="data/sample_auth.log",
        help="Path to the authentication log file."
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed login threshold for suspicious IPs (default: 5)."
    )

    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("--threshold must be at least 1.")

    log_file = Path(args.logfile)

    if not log_file.is_file():
        parser.error(f"Log file not found: {log_file}")

    results = analyze_logs(log_file, args.threshold)
    report = create_report(results, args.threshold)

    print(report)

    output_dir = Path("reports")
    output_dir.mkdir(parents=True, exist_ok=True)

    report_file = output_dir / "analysis_report.txt"
    report_file.write_text(report + "\n", encoding="utf-8")

    print(f"\nReport saved to: {report_file}")


if __name__ == "__main__":
    main()
