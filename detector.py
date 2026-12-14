"""
Brute-Force Login Detector
--------------------------
Reads authentication logs and flags IP addresses with many failed logins in a
short time window (possible brute-force / password-spraying), and raises a
higher-severity alert when a flagged IP later logs in successfully
(possible account compromise).

Supported inputs:
  * Linux auth.log (sshd "Failed password" / "Accepted password" lines)
  * Windows Security log exported to CSV with export_windows_logins.ps1
    (Event ID 4625 = failed logon, 4624 = successful logon)

Usage:
  python detector.py sample_auth.log
  python detector.py windows_logins.csv --threshold 10 --window 5
  python detector.py sample_auth.log --report report.csv
"""

import argparse
import csv
import re
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta

# --- Parsing ---------------------------------------------------------------

SSH_FAILED = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) .*sshd\[\d+\]: Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
SSH_ACCEPTED = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) .*sshd\[\d+\]: Accepted \w+ for "
    r"(?P<user>\S+) from (?P<ip>[\d.]+)"
)


def parse_auth_log(path, year):
    """Yield (time, ip, user, success) from a Linux auth.log file."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            for pattern, success in ((SSH_FAILED, False), (SSH_ACCEPTED, True)):
                m = pattern.search(line)
                if m:
                    ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
                    yield ts, m["ip"], m["user"], success
                    break


def parse_windows_csv(path):
    """Yield (time, ip, user, success) from a CSV made by export_windows_logins.ps1."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            ip = (row.get("IpAddress") or "").strip()
            if ip in ("", "-", "::1", "127.0.0.1"):
                ip = "local"
            ts = datetime.fromisoformat(row["TimeCreated"].strip())
            yield ts, ip, row.get("TargetUserName", "?"), row["Id"].strip() == "4624"


# --- Detection -------------------------------------------------------------

def detect(events, threshold, window_minutes):
    """Sliding-window detection. Returns a list of alert dicts."""
    window = timedelta(minutes=window_minutes)
    recent_fails = defaultdict(deque)   # ip -> times of recent failures
    users_tried = defaultdict(set)      # ip -> usernames attempted
    total_fails = defaultdict(int)
    flagged = {}                        # ip -> alert dict
    alerts = []

    for ts, ip, user, success in sorted(events, key=lambda e: e[0]):
        if success:
            if ip in flagged:
                alerts.append({
                    "severity": "HIGH",
                    "type": "Success after brute force",
                    "ip": ip,
                    "first_seen": flagged[ip]["first_seen"],
                    "detail": f"logged in as '{user}' at {ts} after {total_fails[ip]} failures",
                })
            continue

        total_fails[ip] += 1
        users_tried[ip].add(user)
        q = recent_fails[ip]
        q.append(ts)
        while q and ts - q[0] > window:
            q.popleft()

        if len(q) >= threshold and ip not in flagged:
            kind = "Password spraying" if len(users_tried[ip]) >= 5 else "Brute force"
            alert = {
                "severity": "MEDIUM",
                "type": kind,
                "ip": ip,
                "first_seen": q[0],
                "detail": f"{len(q)} failed logins in {window_minutes} min",
            }
            flagged[ip] = alert
            alerts.append(alert)

    # Fill in final totals for the medium alerts
    for ip, alert in flagged.items():
        alert["detail"] += (f" ({total_fails[ip]} total, "
                            f"{len(users_tried[ip])} usernames tried)")
    return alerts


# --- Output ----------------------------------------------------------------

def print_alerts(alerts, n_events):
    print(f"\nAnalyzed {n_events} login events. Alerts: {len(alerts)}\n")
    if not alerts:
        print("No suspicious activity found.")
        return
    print(f"{'SEVERITY':<8}  {'TYPE':<27}  {'SOURCE IP':<15}  DETAIL")
    print("-" * 100)
    for a in sorted(alerts, key=lambda a: (a["severity"] != "HIGH", a["first_seen"])):
        print(f"{a['severity']:<8}  {a['type']:<27}  {a['ip']:<15}  {a['detail']}")


def write_report(alerts, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["severity", "type", "ip", "first_seen", "detail"])
        w.writeheader()
        w.writerows(alerts)
    print(f"\nReport saved to {path}")


def main():
    p = argparse.ArgumentParser(description="Detect brute-force logins in auth logs.")
    p.add_argument("logfile", help="auth.log file or Windows CSV export")
    p.add_argument("--threshold", type=int, default=5,
                   help="failed logins that trigger an alert (default 5)")
    p.add_argument("--window", type=int, default=10,
                   help="time window in minutes (default 10)")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year for auth.log timestamps (they don't include one)")
    p.add_argument("--report", help="optional CSV file to save alerts to")
    args = p.parse_args()

    if args.logfile.lower().endswith(".csv"):
        events = list(parse_windows_csv(args.logfile))
    else:
        events = list(parse_auth_log(args.logfile, args.year))

    if not events:
        sys.exit("No login events found - check the file format.")

    alerts = detect(events, args.threshold, args.window)
    print_alerts(alerts, len(events))
    if args.report:
        write_report(alerts, args.report)


if __name__ == "__main__":
    main()
