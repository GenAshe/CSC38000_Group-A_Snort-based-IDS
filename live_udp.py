# Computer Security 38000 LEC 2ST Project for Group A
# Members: Gennadiy Ashurov, Karim Khalil, Weijun Huang

import json
import os
import subprocess
from datetime import datetime
from scapy.all import sniff, wrpcap, IP, UDP, TCP, ICMP, Raw

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "logs", "alert.json")
RULES_FILE = os.path.join(BASE_DIR, "rules", "local.rules")
CONFIG_FILE = os.path.join(BASE_DIR, "config", "single-alert.lua")
TEMP_PCAP = "/tmp/live_capture.pcap"



def run_snort_on_pcap(pcap_path):
    cmd = [
        "/usr/local/bin/snort",
        "-q", "-k", "none",
        "-c", CONFIG_FILE,
        "-R", RULES_FILE,
        "-r", pcap_path,
        "-A", "alert_json"
    ]
    res = subprocess.run(cmd, cwd=BASE_DIR, capture_output=True, text=True)
    alerts = []
    for line in res.stdout.splitlines():
        if line.strip():
            try:
                alerts.append(json.loads(line))
            except:
                pass
    return alerts


def log_records(records):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")

recent_pkts = []

def process_packet(pkt):
    raw = bytes(pkt)
    if raw in recent_pkts:
        return
    recent_pkts.append(raw)
    if len(recent_pkts) > 20:
        recent_pkts.pop(0)

    if not pkt.haslayer(IP):
        return

    src = pkt[IP].src
    dst = pkt[IP].dst
    proto = None
    contents = ""

    # check packet type
    if pkt.haslayer(UDP):
        proto = "UDP"
        src = f"{src}:{pkt[UDP].sport}"
        dst = f"{dst}:{pkt[UDP].dport}"
        if pkt.haslayer(Raw):
            contents = pkt[Raw].load.decode("utf-8", errors="ignore")
    elif pkt.haslayer(TCP) and pkt[TCP].flags == "S":
        proto = "TCP"
        src = f"{src}:{pkt[TCP].sport}"
        dst = f"{dst}:{pkt[TCP].dport}"
        contents = "Connection attempt (SYN)"
    elif pkt.haslayer(ICMP) and pkt[ICMP].type in [0, 8]:
        proto = "ICMP"
        contents = "Echo request" if pkt[ICMP].type == 8 else "Echo reply"
    else:
        return

    # save single packet to temp pcap and check with snort
    wrpcap(TEMP_PCAP, pkt)
    matches = run_snort_on_pcap(TEMP_PCAP)

    # avoid duplicate TCP alerts since background snort handles them
    if proto == "TCP" and len(matches) > 0:
        return

    records = []
    if len(matches) > 0:
        for m in matches:
            m["verdict"] = "Alert"
            m["contents"] = contents
            records.append(m)
    else:
        records.append({
            "timestamp": datetime.now().astimezone().isoformat(),
            "proto": proto,
            "src_ap": src,
            "dst_ap": dst,
            "contents": contents,
            "verdict": "No alert",
            "msg": "No signature matched"
        })

    log_records(records)


if __name__ == "__main__":
    print("Listening on loopback interface...")
    try:
        sniff(iface="lo", prn=process_packet, store=0)
    except KeyboardInterrupt:
        print("\nStopped.")