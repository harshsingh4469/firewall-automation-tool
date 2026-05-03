# Firewall Automation Tool

A Python-based firewall configuration and vulnerability assessment tool that simulates Palo Alto Next-Generation Firewall (NGF) policy enforcement. Uses Paramiko for SSH-based rule deployment, Nmap for port scanning, and generates NIST SP 800-53 compliant audit reports.

![Report Preview](preview.png)

---

## Features

- **Automated firewall rule deployment** via SSH using Paramiko
- **Nmap vulnerability scanning** — pre and post hardening comparison
- **Security posture scoring** — quantified before/after improvement
- **NIST SP 800-53 compliance mapping** — every rule mapped to a control
- **HTML audit report** — professional dark-themed report generated automatically
- **Palo Alto NGF simulation** — mirrors real enterprise firewall policy structure

---

## Tech Stack

| Layer | Technology |
|---|---|
| SSH automation | Python 3, Paramiko |
| Vulnerability scanning | Nmap, python-nmap |
| Report generation | Jinja2, HTML/CSS |
| Compliance framework | NIST SP 800-53 |

---

## How It Works

```
Phase 1 — Pre-hardening Nmap scan
        │
        ▼
Phase 2 — SSH into target via Paramiko
          Push 10 firewall rules (DENY/ALLOW)
          Mapped to NIST controls
        │
        ▼
Phase 3 — Post-hardening Nmap scan
          Security posture scored before vs after
        │
        ▼
Phase 4 — HTML audit report generated
          Rules, findings, NIST coverage, scores
```

---

## Firewall Rules

| Rule | Action | Port | NIST Control | Reason |
|---|---|---|---|---|
| R001 | DENY | 23 | AC-17 | Telnet — unencrypted |
| R002 | DENY | 21 | SC-8 | FTP — unencrypted |
| R003 | DENY | 445 | SI-3 | SMB — lateral movement |
| R004 | DENY | 3389 | AC-17 | RDP — brute force target |
| R005 | DENY | 1433 | SC-7 | MSSQL — exposed DB |
| R006 | DENY | 3306 | SC-7 | MySQL — exposed DB |
| R007 | ALLOW | 443 | SC-8 | HTTPS — encrypted web |
| R008 | ALLOW | 22 | AC-17 | SSH — encrypted admin |
| R009 | DENY | 8080 | SC-8 | Alt HTTP — unencrypted |
| R010 | DENY | 5900 | AC-17 | VNC — remote access risk |

---

## Setup & Usage

### Requirements

- Python 3.8+
- Nmap installed (`brew install nmap` on macOS)
- SSH access to target host

### Install dependencies

```bash
python3 -m venv venv
source venv/bin/activate
pip install paramiko python-nmap jinja2
```

### Configure SSH key (for localhost testing)

```bash
ssh-keygen -t ed25519 -f ~/.ssh/firewall_key -N ""
cat ~/.ssh/firewall_key.pub >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

### Run the tool

```bash
sudo venv/bin/python3 run.py
```

### Open the report

```bash
open report_YYYYMMDD_HHMMSS.html
```

---

## Project Structure

```
firewall-automation-tool/
├── firewall.py          # Core logic — SSH, Nmap, scoring, report generation
├── run.py               # Entry point — orchestrates all phases
├── report_template.html # Jinja2 HTML report template
├── venv/                # Python virtual environment
└── .gitignore
```

---

## NIST SP 800-53 Controls Covered

| Control | Description |
|---|---|
| AC-17 | Remote Access — enforce encrypted channels only |
| SC-7  | Boundary Protection — restrict internal service exposure |
| SC-8  | Transmission Confidentiality — enforce encrypted protocols |
| SI-3  | Malicious Code Protection — block lateral movement vectors |

---

## Author

**Harsh Singh** — [github.com/harshsingh4469](https://github.com/harshsingh4469)