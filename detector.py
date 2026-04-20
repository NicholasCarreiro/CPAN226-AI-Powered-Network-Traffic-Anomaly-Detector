"""
AI-Powered Network Traffic Anomaly Detector
CPAN226 - Network Programming Project
Nicholas Carreiro
"""

import threading
import time
import collections
import sys
from datetime import datetime

# Scapy for packet capture
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list

# ML model
from sklearn.ensemble import IsolationForest
import numpy as np

# ─────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────
WINDOW_SECONDS   = 5      # How often we analyze traffic (seconds)
CONTAMINATION    = 0.08   # ~8% of traffic expected to be anomalous
MIN_PACKETS      = 10     # Minimum packets before ML kicks in

# ─────────────────────────────────────────────
#  GLOBALS  (shared between sniffer & analyzer)
# ─────────────────────────────────────────────
packet_window   = []           # raw packet metadata collected this window
lock            = threading.Lock()
model           = IsolationForest(contamination=CONTAMINATION, random_state=42)
model_trained   = False
alert_count     = 0
total_packets   = 0
windows_analyzed = 0

# ─────────────────────────────────────────────
#  COLOURS  (works on most terminals)
# ─────────────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def banner():
    print(f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════════════════╗
║   AI-Powered Network Traffic Anomaly Detector        ║
║   CPAN226 | Humber College                           ║
║   Press Ctrl+C to stop                               ║
╚══════════════════════════════════════════════════════╝
{RESET}
""")

# ─────────────────────────────────────────────
#  FEATURE EXTRACTION
#  Each packet → [protocol_num, dst_port, pkt_size, flags]
# ─────────────────────────────────────────────
def extract_features(pkt_meta):
    """Convert raw packet metadata dict into a numeric feature vector."""
    protocol = pkt_meta["protocol"]   # 6=TCP, 17=UDP, 1=ICMP
    port     = pkt_meta["dst_port"]   # 0 if ICMP
    size     = pkt_meta["size"]
    flags    = pkt_meta["flags"]      # TCP flags as int (SYN=0x02, etc.)
    return [protocol, port, size, flags]

# ─────────────────────────────────────────────
#  PACKET CALLBACK  (runs on every captured packet)
# ─────────────────────────────────────────────
def packet_callback(pkt):
    global total_packets

    if not pkt.haslayer(IP):
        return  # ignore non-IP frames

    ip   = pkt[IP]
    meta = {
        "timestamp": time.time(),
        "src":       ip.src,
        "dst":       ip.dst,
        "size":      len(pkt),
        "protocol":  ip.proto,
        "dst_port":  0,
        "flags":     0,
    }

    if pkt.haslayer(TCP):
        meta["dst_port"] = pkt[TCP].dport
        meta["flags"]    = int(pkt[TCP].flags)
    elif pkt.haslayer(UDP):
        meta["dst_port"] = pkt[UDP].dport

    with lock:
        packet_window.append(meta)
        total_packets += 1

# ─────────────────────────────────────────────
#  ANOMALY CLASSIFICATION  (rule-based labels)
# ─────────────────────────────────────────────
def classify_anomaly(features_row, packets_in_window):
    """Return a human-readable threat label based on features + context."""
    protocol, port, size, flags = features_row

    # SYN flood / port scan: many SYN-only packets (flags == 2)
    syn_count = sum(1 for p in packets_in_window if p["flags"] == 2)
    if syn_count > 20:
        return "⚠  PORT SCAN / SYN FLOOD"

    # ICMP flood: large number of ICMP packets
    icmp_count = sum(1 for p in packets_in_window if p["protocol"] == 1)
    if icmp_count > 30:
        return "⚠  ICMP/PING FLOOD (DDoS)"

    # Unusually large packet
    if size > 1400:
        return "⚠  OVERSIZED PACKET"

    # Uncommon high port (possible C2 / data exfil)
    if port > 49000:
        return "⚠  HIGH EPHEMERAL PORT"

    return "⚠  ANOMALOUS TRAFFIC"

# ─────────────────────────────────────────────
#  ANALYSIS LOOP  (runs every WINDOW_SECONDS)
# ─────────────────────────────────────────────
def analysis_loop():
    global model_trained, alert_count, windows_analyzed

    while True:
        time.sleep(WINDOW_SECONDS)

        with lock:
            window_copy   = list(packet_window)
            packet_window.clear()

        if len(window_copy) < MIN_PACKETS:
            ts = datetime.now().strftime("%H:%M:%S")
            print(f"[{ts}] {YELLOW}Collecting baseline... "
                  f"({len(window_copy)} packets){RESET}")
            continue

        windows_analyzed += 1
        feature_matrix = np.array([extract_features(p) for p in window_copy])

        # Train / update the model on this window
        model.fit(feature_matrix)
        model_trained = True

        predictions  = model.predict(feature_matrix)   # 1=normal, -1=anomaly
        anomaly_mask = predictions == -1
        n_anomalies  = anomaly_mask.sum()

        ts = datetime.now().strftime("%H:%M:%S")

        # ── Protocol breakdown ──────────────────────────────
        tcp_c  = sum(1 for p in window_copy if p["protocol"] == 6)
        udp_c  = sum(1 for p in window_copy if p["protocol"] == 17)
        icmp_c = sum(1 for p in window_copy if p["protocol"] == 1)

        print(f"\n[{ts}] {BOLD}Window #{windows_analyzed} | "
              f"{len(window_copy)} packets{RESET}  "
              f"TCP:{tcp_c}  UDP:{udp_c}  ICMP:{icmp_c}")

        if n_anomalies == 0:
            print(f"  {GREEN}✔ All traffic looks normal{RESET}")
        else:
            alert_count += n_anomalies
            anomalous_pkts = [window_copy[i]
                              for i, flag in enumerate(anomaly_mask) if flag]

            # Deduplicate labels so we don't spam identical alerts
            seen_labels = set()
            for pkt_meta in anomalous_pkts:
                feat = extract_features(pkt_meta)
                label = classify_anomaly(feat, anomalous_pkts)
                key   = (pkt_meta["src"], label)
                if key not in seen_labels:
                    seen_labels.add(key)
                    print(f"  {RED}{label}{RESET}  "
                          f"src={pkt_meta['src']}  "
                          f"dst_port={pkt_meta['dst_port']}  "
                          f"size={pkt_meta['size']}B")

        print(f"  {CYAN}Cumulative → packets={total_packets}  "
              f"alerts={alert_count}{RESET}")

# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────
def main():
    banner()

    # Pick interface automatically (first non-loopback, fallback to lo)
    interfaces = get_if_list()
    iface = next((i for i in interfaces if "Loopback" in i or "lo" in i.lower()),
             next((i for i in interfaces if "lo" not in i and "any" not in i),
             interfaces[0]))

    print(f"{BOLD}Listening on interface: {iface}{RESET}")
    print(f"Analysis window : {WINDOW_SECONDS}s  |  "
          f"Min packets : {MIN_PACKETS}  |  "
          f"Contamination : {CONTAMINATION}\n")

    # Start the analysis thread
    t = threading.Thread(target=analysis_loop, daemon=True)
    t.start()

    # Start sniffing (blocking)
    try:
        sniff(iface=iface, prn=packet_callback, store=False)
    except KeyboardInterrupt:
        pass
    finally:
            print(f"\n{BOLD}── Session Summary ──────────────────────────{RESET}")
            print(f"  Total packets captured : {total_packets}")
            print(f"  Windows analyzed       : {windows_analyzed}")
            print(f"  Total alerts fired     : {alert_count}")
            print(f"{GREEN}Detector stopped. Goodbye.{RESET}\n")
            sys.exit(0)

if __name__ == "__main__":
    main()
