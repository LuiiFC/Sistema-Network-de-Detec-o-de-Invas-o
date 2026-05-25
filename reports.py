import json
from datetime import datetime
from collections import Counter

def generate_report():
    try:
        with open("alerts.log", "r") as f:
            alerts = [json.loads(line) for line in f.readlines()]
    except:
        print("No alerts logged yet!")
        return

    print("\n" + "="*50)
    print("📊 IDS REPORT")
    print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*50)

    print(f"\n📈 Total Alerts: {len(alerts)}")

    # Count by severity
    severities = Counter(a["severity"] for a in alerts)
    print("\n🔴 Alerts by Severity:")
    for sev, count in severities.most_common():
        print(f"   {sev}: {count}")

    # Count by rule
    rules = Counter(a["rule"] for a in alerts)
    print("\n📋 Alerts by Type:")
    for rule, count in rules.most_common():
        print(f"   {rule}: {count}")

    # Top attacking IPs
    ips = Counter(a["src_ip"] for a in alerts)
    print("\n🌐 Top Source IPs:")
    for ip, count in ips.most_common(5):
        print(f"   {ip}: {count} alerts")

    print("\n" + "="*50)