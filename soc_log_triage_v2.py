import csv
from datetime import datetime

ip_attempts = {}
ip_users = {}

with open("sample_auth.log", "r", encoding="utf-8") as file:
    for line in file:
        if "Failed password" in line and "from " in line:
            # Extract IP address
            after_from = line.split("from ")[1]
            ip = after_from.split(" ")[0]

            # Extract targeted username
            before_from = line.split(" from ")[0]
            username = before_from.split(" ")[-1]

            ip_attempts[ip] = ip_attempts.get(ip, 0) + 1
            if ip not in ip_users:
                ip_users[ip] = set()
            ip_users[ip].add(username)

print("=== SOC Brute-Force Triage Report ===")
report_rows = []

for ip, count in ip_attempts.items():
    severity = "HIGH" if count >= 3 else "LOW"
    users_list = ", ".join(sorted(ip_users[ip]))
    print(f"[{severity}] IP: {ip} | Attempts: {count} | Targeted Users: {users_list}")
    report_rows.append([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ip, count, severity, users_list])

with open("triage_report.csv", "w", newline="", encoding="utf-8") as csv_file:
    writer = csv.writer(csv_file)
    writer.writerow(["Timestamp", "Source_IP", "Failed_Attempts", "Severity", "Targeted_Users"])
    writer.writerows(report_rows)

print("\n[+] Report saved to triage_report.csv")