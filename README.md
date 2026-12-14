# Brute-Force Login Detector

A Python tool that reads authentication logs and detects **brute-force attacks**, **password spraying**, and the most dangerous case: **a successful login right after a brute-force attempt** (possible account compromise).

It works on Linux SSH logs (`auth.log`) and on real Windows Security logs (Event IDs 4625/4624).

## What it detects

| Alert | Severity | Logic |
|---|---|---|
| Brute force | MEDIUM | One IP has ≥ *threshold* failed logins inside a sliding time window |
| Password spraying | MEDIUM | Same as above, but the IP tried 5+ different usernames |
| Success after brute force | HIGH | An IP already flagged for brute force then logs in successfully |

Normal users who mistype a password once or twice don't trigger alerts.

## Quick start

```bash
python make_sample_log.py                 # creates sample_auth.log with 3 simulated attacks
python detector.py sample_auth.log --year 2026
python detector.py sample_auth.log --year 2026 --report alerts.csv
```

Example output:

```
SEVERITY  TYPE                         SOURCE IP        DETAIL
HIGH      Success after brute force    45.83.64.9       logged in as 'deploy' after 12 failures
MEDIUM    Brute force                  203.0.113.45     5 failed logins in 10 min (40 total, 1 usernames tried)
MEDIUM    Password spraying            198.51.100.77    5 failed logins in 10 min (8 total, 8 usernames tried)
```

## Running it on your own Windows logs

1. Lock your own Windows account a few times on purpose (type the wrong password 5–6 times at the login screen), then log in normally.
2. Open **PowerShell as Administrator** in this folder and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\export_windows_logins.ps1
   ```
3. Run the detector on the export:
   ```bash
   python detector.py windows_logins.csv --threshold 5 --window 10
   ```
   Your failed attempts should show up, followed by a HIGH alert for the successful login.

> If no 4625 events appear, enable failure auditing: `auditpol /set /subcategory:"Logon" /failure:enable` (admin PowerShell).

## Options

| Flag | Default | Meaning |
|---|---|---|
| `--threshold` | 5 | Failed logins needed to trigger an alert |
| `--window` | 10 | Sliding window in minutes |
| `--year` | current year | Year for auth.log timestamps (they don't include one) |
| `--report` | — | Save alerts to a CSV file |

## How it maps to real SOC work

- **Event ID 4625 / 4624**: the Windows events SOC analysts watch for failed and successful logons.
- **MITRE ATT&CK T1110**: Brute Force (T1110.001 Password Guessing, T1110.003 Password Spraying).
- **Response for a HIGH alert**: disable or reset the account, block the source IP at the firewall, check what the session did after logging in, and enable MFA.

## Skills demonstrated

Python, regular expressions, log analysis, Windows Event Logs, PowerShell, sliding-window detection logic, incident triage.
