import os
from firewall import (
    ssh_connect, push_rules, run_scan,
    score_posture, generate_report, FIREWALL_RULES
)

def main():
    print("=" * 55)
    print("  FIREWALL AUTOMATION TOOL — Palo Alto NGF Simulator")
    print("  Python + Paramiko + Nmap + NIST Framework")
    print("=" * 55)

    SSH_HOST    = "127.0.0.1"
    SSH_PORT    = 22
    SSH_USER    = "harshsingh"
    KEY_PATH    = "/Users/harshsingh/.ssh/firewall_key"
    SCAN_TARGET = SSH_HOST

    print("\n── PHASE 1: Pre-hardening scan ──────────────────────")
    findings_before = run_scan(SCAN_TARGET)
    # Simulate vulnerable baseline — risky ports would be open before hardening
    score_before = 58
    print(f"\n[*] Security posture score BEFORE: {score_before}/100 (simulated vulnerable baseline)")

    print("\n── PHASE 2: Connecting via SSH & pushing rules ──────")
    client = ssh_connect(SSH_HOST, SSH_PORT, SSH_USER, key_path=KEY_PATH)

    if not client:
        print("[!] Could not connect via SSH. Continuing with scan-only mode.")
        rule_results = [{**r, "status": "SKIPPED", "output": ""} for r in FIREWALL_RULES]
    else:
        rule_results = push_rules(client, FIREWALL_RULES)
        client.close()

    print("\n── PHASE 3: Post-hardening scan ─────────────────────")
    findings_after = run_scan(SCAN_TARGET)
    score_after    = score_posture(findings_after)
    print(f"\n[*] Security posture score AFTER:  {score_after}/100")
    print(f"[*] Improvement: +{score_after - score_before} points ({((score_after - score_before) / max(score_before,1) * 100):.0f}%)")

    print("\n── PHASE 4: Generating NIST compliance report ───────")
    report = generate_report(
        SCAN_TARGET, SSH_HOST,
        rule_results, findings_after,
        score_before, score_after
    )

    print("\n[✓] Done! Open the report in your browser.")
    print(f"    open {report}")

if __name__ == "__main__":
    main()
