failed_ips = []

with open("sample_auth.log", "r", encoding="utf-8") as file:
    for line in file:
        if "Failed password" in line and "from " in line:
            after_from = line.split("from ")[1]
            ip = after_from.split(" ")[0]
            failed_ips.append(ip)

unique_ips = set(failed_ips)

print("=== Failed Login Summary ===")
for ip in unique_ips:
    count = failed_ips.count(ip)
    if count >= 3:
        print(f"ALERT: {ip} -> {count} failed attempts (Possible Brute-Force)")
    else:
        print(f"INFO:  {ip} -> {count} failed attempts")