# Delete the empty files and create one complete file
cat > ids.py << 'EOF'
import pyshark
import time
from collections import defaultdict
from colorama import Fore, Style, init
from datetime import datetime
import json

init(autoreset=True)

# Rules
PORT_SCAN_THRESHOLD = 10
DOS_THRESHOLD = 100
BRUTE_FORCE_THRESHOLD = 5
SUSPICIOUS_PORTS = [4444, 1337, 31337, 8888, 9999]
BLACKLIST_IPS = []

RULES = {
    "PORT_SCAN": {"description": "Port scan detected", "severity": "HIGH"},
    "DOS_ATTACK": {"description": "Possible DoS attack", "severity": "CRITICAL"},
    "SUSPICIOUS_PORT": {"description": "Suspicious port connection", "severity": "MEDIUM"},
    "BRUTE_FORCE": {"description": "Possible brute force", "severity": "HIGH"}
}

ip_packet_count = defaultdict(list)
ip_port_count = defaultdict(set)
ssh_attempts = defaultdict(int)

SEVERITY_COLORS = {
    "LOW": Fore.GREEN,
    "MEDIUM": Fore.YELLOW,
    "HIGH": Fore.RED,
    "CRITICAL": Fore.RED + Style.BRIGHT
}

def trigger_alert(rule_name, rule, src_ip, dst_ip, extra=""):
    timestamp = datetime.now().strftime("%H:%M:%S")
    color = SEVERITY_COLORS.get(rule["severity"], Fore.WHITE)
    print(f"\n{color}{'='*50}")
    print(f"🚨 ALERT [{rule['severity']}] - {rule['description']}")
    print(f"   Time: {timestamp} | {src_ip} --> {dst_ip}")
    if extra:
        print(f"   Details: {extra}")
    print(f"{'='*50}{Style.RESET_ALL}")

def analyze_packet(packet):
    try:
        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        now = time.time()

        ip_packet_count[src_ip].append(now)
        ip_packet_count[src_ip] = [t for t in ip_packet_count[src_ip] if now - t < 1]
        if len(ip_packet_count[src_ip]) > DOS_THRESHOLD:
            trigger_alert("DOS_ATTACK", RULES["DOS_ATTACK"], src_ip, dst_ip,
                         f"{len(ip_packet_count[src_ip])} packets/sec")

        if hasattr(packet, 'tcp'):
            dst_port = int(packet.tcp.dstport)
            ip_port_count[src_ip].add(dst_port)
            if len(ip_port_count[src_ip]) > PORT_SCAN_THRESHOLD:
                trigger_alert("PORT_SCAN", RULES["PORT_SCAN"], src_ip, dst_ip,
                             f"Ports scanned: {len(ip_port_count[src_ip])}")
                ip_port_count[src_ip].clear()
            if dst_port in SUSPICIOUS_PORTS:
                trigger_alert("SUSPICIOUS_PORT", RULES["SUSPICIOUS_PORT"], src_ip, dst_ip,
                             f"Port: {dst_port}")
            if dst_port == 22:
                ssh_attempts[src_ip] += 1
                if ssh_attempts[src_ip] >= BRUTE_FORCE_THRESHOLD:
                    trigger_alert("BRUTE_FORCE", RULES["BRUTE_FORCE"], src_ip, dst_ip,
                                 f"SSH attempts: {ssh_attempts[src_ip]}")
                    ssh_attempts[src_ip] = 0
    except AttributeError:
        pass

print(Fore.CYAN + """
╔══════════════════════════════════════════╗
║     🛡️  NETWORK INTRUSION DETECTION     ║
║              SYSTEM v1.0                ║
╚══════════════════════════════════════════╝
""" + Style.RESET_ALL)

print(f"{Fore.GREEN}✅ IDS Started on eth0")
print(f"👀 Monitoring for threats...")
print(f"Press CTRL+C to stop\n")

capture = pyshark.LiveCapture(interface='eth0')
try:
    for packet in capture.sniff_continuously():
        analyze_packet(packet)
except KeyboardInterrupt:
    print(f"\n{Fore.YELLOW}⏹️  IDS Stopped!")
EOF