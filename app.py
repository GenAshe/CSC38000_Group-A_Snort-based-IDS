# Computer Security 38000 LEC 2ST Project for Group A
# Members: Gennadiy Ashurov, Karim Khalil, Weijun Huang

import ipaddress
import json
import os
import re
import subprocess
from datetime import datetime

import pandas as pd
import streamlit as st
from scapy.all import Ether, IP, UDP, Raw, wrpcap

# file paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "logs", "alert.json")
RULES_FILE = os.path.join(BASE_DIR, "rules", "local.rules")
CONFIG_FILE = os.path.join(BASE_DIR, "config", "single-alert.lua")

PROTOCOLS = ["UDP", "TCP", "ICMP", "ICMP echo request", "*"]

RULE_REGEX = re.compile(
    r'alert (udp|tcp|icmp|ip) any any -> (\S+) (\S+) '
    r'\(\s*msg:"([^"\\]*)";\s*(itype:8;\s*)?'
    r'(?:content:"([^"\\]*)";\s*)?sid:(\d+);\s*rev:(\d+);\s*\)'
)


def run_snort(pcap_path):
    if not os.path.exists(RULES_FILE) or not os.path.exists(CONFIG_FILE):
        raise Exception("Missing Snort rules or config file.")

    cmd = [
        "/usr/local/bin/snort",
        "-q", "-k", "none",
        "-c", CONFIG_FILE,
        "-R", RULES_FILE,
        "-r", pcap_path,
        "-A", "alert_json"
    ]
    result = subprocess.run(cmd, cwd=BASE_DIR, capture_output=True, text=True)
    if result.returncode != 0:
        raise Exception(result.stderr.strip() or "Snort failed to run.")

    alerts = []
    for line in result.stdout.splitlines():
        if line.strip():
            alerts.append(json.loads(line))
    return alerts


def save_alerts(records):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def get_alerts():
    if not os.path.exists(LOG_FILE):
        return []
    data = []
    with open(LOG_FILE, "r", errors="ignore") as f:
        for line in f:
            if line.strip():
                try:
                    data.append(json.loads(line))
                except:
                    continue
    return data


def parse_rules(text):
    rows = []
    other = []
    for line in text.splitlines():
        match = RULE_REGEX.fullmatch(line.strip())
        if not match:
            other.append(line)
            continue

        proto, ip, port, msg, echo, content, sid, rev = match.groups()
        if echo and proto != "icmp":
            other.append(line)
            continue

        # decode hex content if needed
        if content and content.startswith("|") and content.endswith("|"):
            try:
                content = bytes.fromhex(content[1:-1]).decode("utf-8")
            except:
                other.append(line)
                continue

        if echo:
            display_proto = "ICMP echo request"
        elif proto == "ip":
            display_proto = "*"
        else:
            display_proto = proto.upper()

        rows.append({
            "Protocol": display_proto,
            "Destination IP": "*" if ip == "any" else ip,
            "Port": "*" if port == "any" else port,
            "Packet contains": content if content else "*",
            "SID": int(sid),
            "message": msg,
            "rev": int(rev)
        })
    return rows, other


def build_rules_text(edited_rows, old_rows, other_lines, old_text):
    old_map = {r["SID"]: r for r in old_rows}
    sids = [int(x) for x in re.findall(r"sid:\s*(\d+)", old_text)]
    next_sid = max(sids) + 1 if sids else 1000001

    lines = list(other_lines)

    for i, row in enumerate(edited_rows):
        proto = str(row.get("Protocol") or "").strip()
        ip = str(row.get("Destination IP") or "*").strip()
        port = str(row.get("Port") or "*").strip()
        content = str(row.get("Packet contains") or "*").strip()

        if proto not in PROTOCOLS:
            raise Exception(f"Row {i+1}: invalid protocol '{proto}'")
        if ip != "*":
            ip = str(ipaddress.IPv4Address(ip))
        if port != "*":
            if not port.isdigit() or int(port) < 0 or int(port) > 65535:
                raise Exception(f"Row {i+1}: port must be 0-65535 or *")
        if proto.startswith("ICMP") and port != "*":
            raise Exception(f"Row {i+1}: ICMP rules must use * for Port")

        raw_sid = row.get("SID")
        old = old_map.get(int(raw_sid)) if raw_sid and str(raw_sid).isdigit() else None

        if old:
            sid = old["SID"]
            msg = old["message"]
            if (old["Protocol"] != proto or old["Destination IP"] != ip or
                    old["Port"] != port or old["Packet contains"] != content):
                rev = old["rev"] + 1
            else:
                rev = old["rev"]
        else:
            sid = next_sid
            next_sid += 1
            msg = f"Local signature {sid}"
            rev = 1

        snort_ip = "any" if ip == "*" else ip
        snort_port = "any" if port == "*" else port

        opts = ""
        if proto == "ICMP echo request":
            opts += "itype:8; "
        if content != "*":
            hex_str = content.encode("utf-8").hex(" ")
            opts += f'content:"|{hex_str}|"; '

        if proto == "*" and port != "*":
            snort_protos = ["udp", "tcp"]
        elif proto == "*":
            snort_protos = ["ip"]
        else:
            snort_protos = [proto.split()[0].lower()]

        for idx, sp in enumerate(snort_protos):
            rule_sid = sid if idx == 0 else next_sid
            if idx > 0:
                next_sid += 1
            lines.append(
                f'alert {sp} any any -> {snort_ip} {snort_port} '
                f'(msg:"{msg}"; {opts}sid:{rule_sid}; rev:{rev};)'
            )

    return "\n".join(lines) + "\n"


# --- Streamlit UI ---
st.set_page_config(page_title="Snort IDS", layout="wide")
st.sidebar.title("Snort IDS")
page = st.sidebar.radio("Navigation", ["Alerts", "Test packet", "Rules"])
st.title(page)

if page == "Alerts":
    col1, col2 = st.columns([1, 5])
    if col1.button("Refresh"):
        st.rerun()
    if col2.button("Clear alerts"):
        if os.path.exists(LOG_FILE):
            open(LOG_FILE, "w").close()
        st.rerun()

    records = get_alerts()
    alarm_count = len([r for r in records if r.get("verdict", "Alert") != "No alert"])

    m1, m2 = st.columns(2)
    m1.metric("Total alarms", alarm_count)
    m2.metric("Total packets", len(records))

    if len(records) == 0:
        st.info("No alerts logged yet.")
    else:
        df = pd.DataFrame(records)
        if "verdict" not in df.columns:
            df["verdict"] = "Alert"
        else:
            df["verdict"] = df["verdict"].fillna("Alert")

        proto_opts = ["All"]
        if "proto" in df.columns:
            proto_opts += sorted(df["proto"].dropna().unique().tolist())

        rule_opts = ["All"]
        if "rule" in df.columns:
            rule_opts += sorted(df["rule"].dropna().unique().tolist())

        f1, f2 = st.columns(2)
        sel_proto = f1.selectbox("Protocol", proto_opts)
        sel_rule = f2.selectbox("Rule ID", rule_opts)
        search_txt = st.text_input("Search messages").strip()

        filtered = df.copy()
        if sel_proto != "All" and "proto" in filtered.columns:
            filtered = filtered[filtered["proto"] == sel_proto]
        if sel_rule != "All" and "rule" in filtered.columns:
            filtered = filtered[filtered["rule"] == sel_rule]
        if search_txt and "msg" in filtered.columns:
            filtered = filtered[filtered["msg"].fillna("").str.contains(search_txt, case=False)]

        # newest first
        filtered = filtered.iloc[::-1]

        if len(filtered) > 0:
            st.dataframe(filtered, hide_index=True, use_container_width=True)
        else:
            st.info("No alerts match your filters.")

elif page == "Test packet":
    with st.form("test_form"):
        dest_ip = st.text_input("Destination IPv4 address", "127.0.0.1")
        dest_port = st.number_input("Destination UDP port", min_value=0, max_value=65535, value=49000)
        contents = st.text_area("Packet contents", "IDS-LAB-MARKER")
        send_btn = st.form_submit_button("Send to Snort")

    if send_btn:
        try:
            # build a test udp packet with scapy
            ipaddress.IPv4Address(dest_ip.strip())
            pkt = Ether() / IP(src="127.0.0.1", dst=dest_ip.strip()) / UDP(sport=49152, dport=int(dest_port)) / Raw(load=contents.encode("utf-8"))
            temp_pcap = "/tmp/test_packet.pcap"
            wrpcap(temp_pcap, pkt)

            matches = run_snort(temp_pcap)
            if matches:
                records = []
                for m in matches:
                    m["verdict"] = "Alert"
                    m["contents"] = contents
                    records.append(m)
                st.warning(f"Triggered {len(records)} alert(s).")
            else:
                records = [{
                    "timestamp": datetime.now().astimezone().isoformat(),
                    "proto": "UDP",
                    "src_ap": "127.0.0.1:49152",
                    "dst_ap": f"{dest_ip.strip()}:{int(dest_port)}",
                    "contents": contents,
                    "verdict": "No alert",
                    "msg": "No signature matched"
                }]
                st.success("Packet tested: no alert triggered.")

            save_alerts(records)
        except Exception as e:
            st.error(str(e))

elif page == "Rules":
    if not os.path.exists(RULES_FILE):
        st.error(f"Rules file not found: {RULES_FILE}")
    else:
        with open(RULES_FILE, "r") as f:
            current_text = f.read()

        rows, other_lines = parse_rules(current_text)

        table_rows = []
        for r in rows:
            table_rows.append({
                "Protocol": r["Protocol"],
                "Destination IP": r["Destination IP"],
                "Port": r["Port"],
                "Packet contains": r["Packet contains"],
                "SID": r["SID"]
            })

        df_rules = pd.DataFrame(table_rows, columns=["Protocol", "Destination IP", "Port", "Packet contains", "SID"])

        st.caption("Edit cells directly, use the bottom row to add a rule, or select rows and press Delete.")
        edited_df = st.data_editor(
            df_rules,
            num_rows="dynamic",
            hide_index=True,
            use_container_width=True,
            column_config={
                "Protocol": st.column_config.SelectboxColumn("Protocol", options=PROTOCOLS, default="UDP", required=True),
                "Destination IP": st.column_config.TextColumn("Destination IP", default="*"),
                "Port": st.column_config.TextColumn("Port", default="*"),
                "Packet contains": st.column_config.TextColumn("Packet contains", default="*"),
                "SID": st.column_config.NumberColumn("SID", disabled=True),
            },
        )

        if st.button("Save Rules", type="primary"):
            try:
                edited_rows = edited_df.fillna("").to_dict(orient="records")
                new_text = build_rules_text(edited_rows, rows, other_lines, current_text)

                # test rules with snort before overwriting
                temp_rules = os.path.join(BASE_DIR, "rules", "temp_check.rules")
                with open(temp_rules, "w") as f:
                    f.write(new_text)

                check = subprocess.run(
                    ["/usr/local/bin/snort", "-T", "-c", CONFIG_FILE, "-R", temp_rules],
                    cwd=BASE_DIR,
                    capture_output=True,
                    text=True
                )
                os.remove(temp_rules)

                if check.returncode != 0:
                    raise Exception(check.stdout.strip() or check.stderr.strip() or "Invalid Snort rules.")

                with open(RULES_FILE, "w") as f:
                    f.write(new_text)

                st.success("Rules validated and saved.")
                st.rerun()
            except Exception as e:
                st.error(str(e))

        extra = [l for l in other_lines if l.strip() and not l.strip().startswith("#")]
        if extra:
            st.caption("Additional active Snort rules")
            st.code("\n".join(other_lines), language="text")