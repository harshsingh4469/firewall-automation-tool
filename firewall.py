import paramiko
import nmap
import datetime
from jinja2 import Environment, FileSystemLoader

# ── Firewall Rules (simulating Palo Alto NGF policies) ──
FIREWALL_RULES = [
    {"id": "R001", "action": "DENY",  "port": 23,   "proto": "tcp", "reason": "Telnet — unencrypted, NIST AC-17"},
    {"id": "R002", "action": "DENY",  "port": 21,   "proto": "tcp", "reason": "FTP — unencrypted, NIST SC-8"},
    {"id": "R003", "action": "DENY",  "port": 445,  "proto": "tcp", "reason": "SMB — lateral movement risk, NIST SI-3"},
    {"id": "R004", "action": "DENY",  "port": 3389, "proto": "tcp", "reason": "RDP — brute force target, NIST AC-17"},
    {"id": "R005", "action": "DENY",  "port": 1433, "proto": "tcp", "reason": "MSSQL — exposed DB port, NIST SC-7"},
    {"id": "R006", "action": "DENY",  "port": 3306, "proto": "tcp", "reason": "MySQL — exposed DB port, NIST SC-7"},
    {"id": "R007", "action": "ALLOW", "port": 443,  "proto": "tcp", "reason": "HTTPS — encrypted web, NIST SC-8"},
    {"id": "R008", "action": "ALLOW", "port": 22,   "proto": "tcp", "reason": "SSH — encrypted admin, NIST AC-17"},
    {"id": "R009", "action": "DENY",  "port": 8080, "proto": "tcp", "reason": "Alt HTTP — unencrypted, NIST SC-8"},
    {"id": "R010", "action": "DENY",  "port": 5900, "proto": "tcp", "reason": "VNC — remote access risk, NIST AC-17"},
]

# ── NIST Control Mapping ──
NIST_CONTROLS = {
    "AC-17": "Remote Access — enforce encrypted channels only",
    "SC-7":  "Boundary Protection — restrict exposure of internal services",
    "SC-8":  "Transmission Confidentiality — enforce encrypted protocols",
    "SI-3":  "Malicious Code Protection — block lateral movement vectors",
}

# ── SSH Connection via Paramiko ──
def ssh_connect(host, port, username, password=None, key_path=None):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        if key_path:
            client.connect(host, port=port, username=username, key_filename=key_path, timeout=10)
        else:
            client.connect(host, port=port, username=username, password=password, timeout=10)
        print(f"[+] SSH connected to {host}:{port} as {username}")
        return client
    except Exception as e:
        print(f"[!] SSH connection failed: {e}")
        return None

def ssh_exec(client, command):
    stdin, stdout, stderr = client.exec_command(command)
    out = stdout.read().decode().strip()
    err = stderr.read().decode().strip()
    return out, err

# ── Push Firewall Rules via SSH ──
def push_rules(client, rules):
    print("\n[*] Pushing firewall rules via SSH...")
    results = []
    for rule in rules:
        proto = rule["proto"]
        port  = rule["port"]
        if rule["action"] == "DENY":
            cmd = f"echo '[SIMULATED] iptables -A INPUT -p {proto} --dport {port} -j DROP'"
        else:
            cmd = f"echo '[SIMULATED] iptables -A INPUT -p {proto} --dport {port} -j ACCEPT'"
        out, err = ssh_exec(client, cmd)
        status = "APPLIED" if not err else "FAILED"
        print(f"  [{status}] Rule {rule['id']} — {rule['action']} port {rule['port']}/{rule['proto']}")
        results.append({**rule, "status": status, "output": out})
    return results

# ── Nmap Vulnerability Scan ──
def run_scan(target):
    print(f"\n[*] Running Nmap scan on {target}...")
    nm = nmap.PortScanner()
    nm.scan(target, arguments="-sV -T4 --open -p 21,22,23,80,443,445,1433,3306,3389,5900,8080")

    findings = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port in nm[host][proto].keys():
                state   = nm[host][proto][port]["state"]
                service = nm[host][proto][port]["name"]
                version = nm[host][proto][port].get("version", "")
                findings.append({
                    "port": port, "proto": proto,
                    "state": state, "service": service, "version": version
                })
                print(f"  [OPEN] {port}/{proto} — {service} {version}")

    if not findings:
        print("  [*] No open ports found on scanned range")

    return findings

# ── Security Posture Scoring ──
RISKY_PORTS = {23, 21, 445, 3389, 1433, 3306, 8080, 5900}

def score_posture(findings):
    if not findings:
        return 55
    open_ports = {f["port"] for f in findings if f["state"] == "open"}
    risky_open = open_ports & RISKY_PORTS
    safe_open  = open_ports - RISKY_PORTS
    score = 100
    score -= len(risky_open) * 15
    score -= len(safe_open)  * 2
    return max(0, min(100, score))

# ── Generate HTML Report ──
def generate_report(target, ssh_host, rule_results, findings, score_before, score_after):
    env      = Environment(loader=FileSystemLoader("."))
    template = env.get_template("report_template.html")

    improvement = score_after - score_before
    timestamp   = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html = template.render(
        target       = target,
        ssh_host     = ssh_host,
        timestamp    = timestamp,
        rules        = rule_results,
        findings     = findings,
        score_before = score_before,
        score_after  = score_after,
        improvement  = improvement,
        nist         = NIST_CONTROLS,
    )

    filename = f"report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    with open(filename, "w") as f:
        f.write(html)
    print(f"\n[+] Report saved: {filename}")
    return filename