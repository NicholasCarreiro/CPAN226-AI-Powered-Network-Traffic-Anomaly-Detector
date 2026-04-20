# AI-Powered Network Traffic Anomaly Detector

**CPAN226 – Network Programming**

## What it does

Real-time packet capture using **Scapy** + **Isolation Forest** (ML) to detect:

* SYN Flood / Port Scans
* ICMP DDoS Floods
* Oversized / data-exfiltration packets
* High ephemeral port activity

\---

## Project Structure

```
CPAN226-AI-Powered-Network-Traffic-Anomaly-Detector
├── detector.py     ← Main detector (run this first)
├── simulator.py    ← Traffic generator for demo/testing
└── README.md
```

\---

## Setup

### 1\. Install dependencies

```bash
pip install scapy scikit-learn numpy

or 

python -m pip install scapy scikit-learn numpy
```

### 2\. Run the detector (requires root/admin for raw socket access)

```bash
# Linux / macOS
sudo python3 detector.py

# Windows (run terminal as Administrator)
python detector.py
```

### 3\. In a second terminal, run the traffic simulator

```bash
# Full demo sequence
sudo python3 simulator.py demo

# Or individual modes:
sudo python3 simulator.py normal
sudo python3 simulator.py synflood
sudo python3 simulator.py icmpflood
```

\---

## How it works

### Packet Capture (Scapy)

Scapy uses a **raw socket** bound to a network interface to capture every incoming and outgoing IP packet at the OS level — before the firewall or application layer processes it.

Each packet is parsed and its metadata is extracted into a feature vector:

|Feature|Description|
|-|-|
|`protocol`|IP protocol number (TCP=6, UDP=17, ICMP=1)|
|`dst\\\\\\\_port`|Destination port number|
|`size`|Total packet size in bytes|
|`flags`|TCP control flags (SYN=0x02, ACK=0x10, etc.)|

### ML Model (Isolation Forest)

**Isolation Forest** is an unsupervised anomaly detection algorithm — it requires **no labeled training data**. It works by randomly partitioning the feature space into trees and measuring how quickly a data point can be "isolated." Anomalous points (unusual traffic) are isolated in fewer splits.

* `contamination=0.08` → expects \~8% of traffic to be anomalous
* Retrained every 5-second window as new traffic arrives
* Returns `1` for normal, `-1` for anomaly

### Analysis Windows

Every 5 seconds, the captured packets are analyzed as a batch. The model scores each packet and anomalies trigger rule-based classification to produce a human-readable alert.

\---

## Network Concepts Demonstrated

* **Raw Sockets** — direct OS-level packet access
* **TCP/IP Protocol Stack** — parsing Ethernet → IP → TCP/UDP/ICMP headers
* **TCP Flags** — SYN, ACK, FIN used to detect flood patterns
* **Port Numbers** — well-known (0–1023), registered (1024–49151), ephemeral (49152–65535)
* **DDoS Patterns** — high-rate identical packets overwhelming a host
* **Data Encapsulation** — each layer wraps the payload of the layer above

\---

## Dependencies

|Package|Version|Purpose|
|-|-|-|
|scapy|2.5+|Packet capture \& crafting|
|scikit-learn|1.3+|Isolation Forest ML model|
|numpy|1.24+|Feature matrix operations|



