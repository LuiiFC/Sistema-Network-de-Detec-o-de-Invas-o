# Detection thresholds
PORT_SCAN_THRESHOLD = 10
DOS_THRESHOLD = 100
BRUTE_FORCE_THRESHOLD = 5

# Suspicious ports
SUSPICIOUS_PORTS = [4444, 1337, 31337, 8888, 9999]

# Known malicious IPs
BLACKLIST_IPS = [
    "192.168.1.666",
]

# Rules definition
RULES = {
    "PORT_SCAN": {
        "description": "Port scan detected",
        "severity": "HIGH",
        "threshold": PORT_SCAN_THRESHOLD
    },
    "DOS_ATTACK": {
        "description": "Possible DoS attack",
        "severity": "CRITICAL",
        "threshold": DOS_THRESHOLD
    },
    "SUSPICIOUS_PORT": {
        "description": "Connection on suspicious port",
        "severity": "MEDIUM",
        "threshold": 1
    },
    "BLACKLISTED_IP": {
        "description": "Blacklisted IP detected",
        "severity": "CRITICAL",
        "threshold": 1
    },
    "BRUTE_FORCE": {
        "description": "Possible brute force attack",
        "severity": "HIGH",
        "threshold": BRUTE_FORCE_THRESHOLD
    }
}