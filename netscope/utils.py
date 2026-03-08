from __future__ import annotations

from datetime import datetime, timezone

COMMON_PORTS: list[int] = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 162, 179, 389, 443, 445, 465, 514, 515, 587, 631, 636, 873, 902,
    989, 990, 993, 995, 1025, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2082,
    2083, 2222, 2375, 2376, 3000, 3128, 3306, 3389, 3478, 4000, 4444, 4567,
    5000, 5060, 5061, 5432, 5601, 5672, 5900, 5984, 5985, 5986, 6000, 6379,
    6443, 7001, 7070, 7199, 7443, 8000, 8008, 8080, 8081, 8088, 8090, 8443,
    8888, 9000, 9090, 9200, 9300, 9418, 9999, 10000, 11211, 27017,
]

SERVICE_HINTS: dict[int, str] = {
    20: "FTP Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    110: "POP3", 111: "RPC", 123: "NTP", 135: "MS RPC", 137: "NetBIOS",
    138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    162: "SNMP Trap", 179: "BGP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 514: "Syslog", 515: "LPD", 587: "Submission",
    631: "IPP", 636: "LDAPS", 873: "rsync", 902: "VMware", 989: "FTPS Data",
    990: "FTPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS",
    2082: "cPanel", 2083: "cPanel SSL", 2222: "DirectAdmin", 2375: "Docker",
    2376: "Docker TLS", 3000: "Node/Dev Server", 3128: "Proxy", 3306: "MySQL",
    3389: "RDP", 3478: "STUN", 4000: "App", 4444: "App", 4567: "App",
    5000: "App", 5060: "SIP", 5061: "SIP TLS", 5432: "PostgreSQL",
    5601: "Kibana", 5672: "AMQP", 5900: "VNC", 5984: "CouchDB",
    5985: "WinRM", 5986: "WinRM TLS", 6379: "Redis", 6443: "Kubernetes",
    7001: "WebLogic", 7070: "App", 7199: "Cassandra", 7443: "HTTPS Alt",
    8000: "HTTP Alt", 8008: "HTTP Alt", 8080: "HTTP Alt", 8081: "HTTP Alt",
    8088: "HTTP Alt", 8090: "HTTP Alt", 8443: "HTTPS Alt", 8888: "HTTP Alt",
    9000: "App", 9090: "App", 9200: "Elasticsearch", 9300: "Elasticsearch",
    9418: "Git", 9999: "App", 10000: "Webmin", 11211: "Memcached",
    27017: "MongoDB",
}

SECURITY_HEADER_MAP: dict[str, str] = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
    "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_ports(raw: str) -> list[int]:
    values: set[int] = set()
    for block in raw.split(","):
        token = block.strip()
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start = int(start_s)
            end = int(end_s)
            if start > end:
                start, end = end, start
            for port in range(start, end + 1):
                if 1 <= port <= 65535:
                    values.add(port)
        else:
            port = int(token)
            if 1 <= port <= 65535:
                values.add(port)
    return sorted(values)


def pick_top_ports(count: int) -> list[int]:
    count = max(1, min(count, len(COMMON_PORTS)))
    return COMMON_PORTS[:count]
