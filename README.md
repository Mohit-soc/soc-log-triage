# SOC Log Triage (`soc-log-triage`)

Automated Python log triage utility built for SOC workflows to parse SSH authentication logs, detect brute-force attempts, identify targeted usernames, assign severity (`HIGH` / `LOW`), and export an audit-ready CSV incident report (`triage_report.csv`).

## Features
- Parses SSH `Failed password` log entries and extracts source IPs and targeted usernames
- Flags potential brute-force activity (`HIGH` for 3+ failed attempts, `LOW` otherwise)
- Generates `triage_report.csv` with timestamps, severity, attempt counts, and targeted accounts

## Usage
```bash
python soc_log_triage_v2.py
