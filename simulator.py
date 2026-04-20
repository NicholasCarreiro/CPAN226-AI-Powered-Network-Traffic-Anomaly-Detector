"""
Traffic Simulator for Demo/Testing
Generates: normal traffic, SYN flood, ICMP flood, port scan
Run AFTER starting detector.py in another terminal.

Usage:
  python simulator.py normal     # baseline normal traffic
  python simulator.py synflood   # simulates SYN flood / port scan
  python simulator.py icmpflood  # simulates ICMP DDoS
  python simulator.py demo       # runs all scenarios in sequence (recommended)
"""

import sys
import time
import random
from scapy.all import IP, TCP, UDP, ICMP, send, conf

conf.verb = 0  # suppress scapy output

TARGET = "127.0.0.1"  # loopback — safe, no real traffic leaves your machine

BOLD  = "\033[1m"
GREEN = "\033[92m"
RED   = "\033[91m"
CYAN  = "\033[96m"
RESET = "\033[0m"

COMMON_PORTS = [80, 443, 53, 8080, 3306, 5432, 22, 25]

# ─────────────────────────────────────────────
#  TRAFFIC GENERATORS
# ─────────────────────────────────────────────

def send_normal(n=40):
    """Send realistic-looking HTTP/DNS/DB traffic."""
    print(f"{GREEN}[SIM] Sending {n} normal packets (HTTP/DNS/UDP)...{RESET}")
    for _ in range(n):
        port = random.choice(COMMON_PORTS)
        size = random.randint(64, 900)
        payload = b"X" * size

        if random.random() < 0.6:
            # TCP with ACK flag (established connection)
            pkt = IP(dst=TARGET) / TCP(dport=port, flags="A") / payload
        else:
            # UDP (DNS / game traffic)
            pkt = IP(dst=TARGET) / UDP(dport=port) / payload

        send(pkt)
        time.sleep(random.uniform(0.02, 0.1))
    print(f"{GREEN}[SIM] Normal traffic done.{RESET}\n")


def send_syn_flood(n=60):
    """Simulate SYN flood / port scan: rapid SYN-only packets to random ports."""
    print(f"{RED}[SIM] Launching SYN FLOOD ({n} packets)...{RESET}")
    for _ in range(n):
        port = random.randint(1, 65535)   # scanning random ports
        pkt  = IP(dst=TARGET) / TCP(dport=port, flags="S")
        send(pkt)
        time.sleep(0.01)   # very fast = flood
    print(f"{RED}[SIM] SYN flood done.{RESET}\n")


def send_icmp_flood(n=60):
    """Simulate ICMP/ping DDoS flood."""
    print(f"{RED}[SIM] Launching ICMP FLOOD ({n} packets)...{RESET}")
    for _ in range(n):
        pkt = IP(dst=TARGET) / ICMP() / (b"A" * random.randint(56, 1400))
        send(pkt)
        time.sleep(0.01)
    print(f"{RED}[SIM] ICMP flood done.{RESET}\n")


def send_oversized(n=15):
    """Send suspiciously large packets (possible data exfiltration)."""
    print(f"{RED}[SIM] Sending oversized packets ({n} packets)...{RESET}")
    for _ in range(n):
        port = random.randint(49000, 65000)   # high ephemeral port
        pkt  = IP(dst=TARGET) / TCP(dport=port, flags="A") / (b"Z" * 1450)
        send(pkt)
        time.sleep(0.05)
    print(f"{RED}[SIM] Oversized packets done.{RESET}\n")


# ─────────────────────────────────────────────
#  DEMO MODE  — full scripted scenario
# ─────────────────────────────────────────────

def run_demo():
    print(f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════╗
║   Traffic Simulator — DEMO MODE          ║
╚══════════════════════════════════════════╝
{RESET}
Scenario timeline:
  0s  → Normal traffic baseline
  15s → SYN Flood attack
  30s → Brief normal recovery
  40s → ICMP Flood attack
  55s → Oversized packets
  65s → Normal traffic resumed
""")
    time.sleep(2)

    print(f"{BOLD}[PHASE 1] Baseline normal traffic{RESET}")
    send_normal(40)
    time.sleep(3)

    print(f"{BOLD}[PHASE 2] Attack — SYN Flood / Port Scan{RESET}")
    send_syn_flood(60)
    time.sleep(3)

    print(f"{BOLD}[PHASE 3] Recovery — normal traffic{RESET}")
    send_normal(20)
    time.sleep(3)

    print(f"{BOLD}[PHASE 4] Attack — ICMP DDoS Flood{RESET}")
    send_icmp_flood(60)
    time.sleep(3)

    print(f"{BOLD}[PHASE 5] Attack — Oversized / Exfil packets{RESET}")
    send_oversized(15)
    time.sleep(3)

    print(f"{BOLD}[PHASE 6] Return to normal traffic{RESET}")
    send_normal(30)

    print(f"\n{GREEN}{BOLD}Demo simulation complete!{RESET}")


# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────

COMMANDS = {
    "normal":    send_normal,
    "synflood":  send_syn_flood,
    "icmpflood": send_icmp_flood,
    "oversized": send_oversized,
    "demo":      run_demo,
}

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "demo"
    if mode not in COMMANDS:
        print(f"Usage: python simulator.py [{' | '.join(COMMANDS)}]")
        sys.exit(1)
    print(f"Running mode: {BOLD}{mode}{RESET}\n")
    COMMANDS[mode]()
