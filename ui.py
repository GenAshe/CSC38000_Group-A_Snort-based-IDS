# Group A Snort-IDS
# Members: Gennadiy Ashurov, Karim Khalil, and Weijun Huang

from pathlib import Path
import tempfile

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

import backend

LIVE_TABLE_HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; font: 14px system-ui, sans-serif; color: var(--text,#222); background: var(--background,#fff); }
  #viewport { height:430px; overflow:auto; border:1px solid #8885; border-radius:6px; }
  table { border-collapse:collapse; width:100%; font-size:12px; white-space:nowrap; }
  th { position:sticky; top:0; text-align:left; background:var(--background,#fff); z-index:1; padding:10px; border-bottom:1px solid #8885; }
  td { padding:7px 10px; border-bottom:1px solid #8882; }
  tr.no_alert { background:rgba(35,175,86,.13); }
  tr[role="button"] { cursor:pointer; }
  tr[role="button"]:hover { box-shadow:inset 0 0 0 1px #8888; }
  tr.alert { background:rgba(230,54,54,.17); }
  tr.pending { background:rgba(226,171,32,.14); }
  tr.unknown { background:rgba(130,130,130,.12); }
  tr:focus { outline:2px solid #3285d2; outline-offset:-2px; }
  .empty { padding:30px; text-align:center; opacity:.7; }
  .alarm { font-weight:600; text-align:center; }
</style>
</head>
<body>
  <div id="viewport" role="region" aria-label="Live network packet summaries" tabindex="0">
    <table><thead><tr><th>ID</th><th>Protocol</th><th>Alarm</th><th>Source</th><th>Destination</th><th>Time of last instance</th><th>Count</th></tr></thead><tbody id="rows"></tbody></table>
  </div>
<script>
  const viewport = document.getElementById('viewport');
  const tbody = document.getElementById('rows');
  let follow = true, latestRows = [], busy = false, pointerDown = false;
  function send(type, more={}) { parent.postMessage({isStreamlitMessage:true,type,...more}, '*'); }
  function endpoint(ip, port) {
    if (!ip) return '—';
    return port == null || port === '' ? String(ip) : (String(ip).includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`);
  }
  function activate(packet) {
    if (busy || !packet.can_create_rule) return;
    busy = true;
    send('streamlit:setComponentValue', {value:{group_key:packet.group_key,event_id:Date.now()+'-'+Math.random()},dataType:'json'});
  }
  function render(packets) {
    const before = viewport.scrollTop;
    const fragment = document.createDocumentFragment();
    for (const packet of packets) {
      const tr = document.createElement('tr');
      tr.dataset.groupKey = packet.group_key;
      tr.className = packet.status || 'unknown';
      const canAdd = packet.can_create_rule;
      tr.title = canAdd ? 'Click to add rule' : 'This packet has no supported rule fields.';
      if (canAdd) {
        tr.tabIndex = 0;
        tr.setAttribute('role','button');
        tr.setAttribute('aria-label', `Create rule from packet ${packet.id}`);
        tr.addEventListener('click', () => activate(packet));
        tr.addEventListener('keydown', event => { if (event.key==='Enter' || event.key===' ') { event.preventDefault(); activate(packet); } });
      }
      const values = [packet.id,packet.protocol || '',packet.status === 'alert' ? 'x' : '',endpoint(packet.src_ip,packet.src_port),endpoint(packet.dst_ip,packet.dst_port),packet.timestamp || '',packet.count];
      for (let i=0; i<values.length; i++) {
        const td = document.createElement('td');
        td.textContent = String(values[i]);
        if (i===2) td.className='alarm';
        tr.appendChild(td);
      }
      fragment.appendChild(tr);
    }
    if (!packets.length) {
      const tr = document.createElement('tr'), td = document.createElement('td');
      td.colSpan=7; td.className='empty'; td.textContent='No packets yet.';
      tr.appendChild(td); fragment.appendChild(tr);
    }
    const focusedGroup = document.activeElement?.dataset?.groupKey;
    tbody.replaceChildren(fragment);
    if (focusedGroup) [...tbody.children].find(row => row.dataset.groupKey===focusedGroup)?.focus({preventScroll:true});
    viewport.scrollTop = follow ? viewport.scrollHeight : before;
  }
  viewport.addEventListener('scroll', () => {
    follow = viewport.scrollHeight - viewport.scrollTop - viewport.clientHeight < 25;
  });
  // Keep the row under the pointer fixed for the duration of a click.
  viewport.addEventListener('pointerdown', () => { pointerDown=true; });
  function releasePointer() {
    pointerDown=false;
    requestAnimationFrame(() => { if (!busy) render(latestRows); });
  }
  window.addEventListener('pointerup', releasePointer);
  window.addEventListener('pointercancel', releasePointer);
  window.addEventListener('message', event => {
    if (event.source !== parent || event.data?.type !== 'streamlit:render') return;
    const args=event.data.args;
    const theme=event.data.theme || {};
    document.body.style.setProperty('--text',theme.textColor || '#222');
    document.body.style.setProperty('--background',theme.backgroundColor || '#fff');
    latestRows=args.packets || []; busy=false;
    if (!pointerDown) render(latestRows);
    send('streamlit:setFrameHeight',{height:440});
  });
  send('streamlit:componentReady',{apiVersion:1});
  send('streamlit:setFrameHeight',{height:440});
</script>
</body>
</html>
'''


@st.cache_resource
def live_component(html):
    directory = tempfile.TemporaryDirectory(prefix="snort-table-")
    index = Path(directory.name) / "index.html"
    index.write_text(html, encoding="utf-8")
    component = components.declare_component("live_traffic", path=directory.name)
    return component, directory


def live_page():
    live_table, _ = live_component(LIVE_TABLE_HTML)

    @st.fragment(run_every="1s")
    def refresh():
        display = []
        for packet in backend.list_packet_groups(limit=1000):
            row = dict(packet)
            try:
                backend.packet_to_rule(packet)
                row["can_create_rule"] = True
            except (ValueError, TypeError):
                row["can_create_rule"] = False
            display.append(row)
        event = live_table(packets=display, key="packet_feed", default=None)
        if event and event.get("event_id") != st.session_state.get("last_packet_event"):
            st.session_state.last_packet_event = event.get("event_id")
            try:
                packet = backend.get_packet_group(event.get("group_key"))
                if packet is None:
                    raise ValueError("That packet group has left the retained history. Choose a newer packet.")
                backend.add_rule(backend.packet_to_rule(packet))
                st.session_state.pop("packet_rule_error", None)
            except (ValueError, OSError, RuntimeError) as error:
                st.session_state.packet_rule_error = str(error)
            st.rerun(scope="fragment")
        if st.session_state.get("packet_rule_error"):
            st.error(st.session_state.packet_rule_error)
    refresh()


def alerts_page():
    col1, col2, col3 = st.columns([1, 1, 4])
    if col1.button("Refresh"):
        st.rerun()
    if col2.button("Clear alerts"):
        backend.clear_alerts()
        st.rerun()
    if col3.button("Clear traffic"):
        backend.clear_traffic()
        st.rerun()

    records = backend.list_alerts()
    alarm_count = sum(record.get("verdict", "Alert") != "No alert" for record in records)
    test_count = len({record["test_id"] for record in records if record.get("test_id")})
    m1, m2 = st.columns(2)
    m1.metric("Total alarms", alarm_count)
    m2.metric("Total packets", backend.get_status().get("total_packets", 0) + test_count)

    if not records:
        st.info("No alerts logged yet.")
        return
    columns = ["proto", "src_ap", "dst_ap", "rule", "msg", "contents", "verdict"]
    df = pd.DataFrame(records)
    if "verdict" not in df.columns:
        df["verdict"] = "Alert"
    else:
        df["verdict"] = df["verdict"].fillna("Alert")
    for column in columns:
        if column in df.columns:
            df[column] = df[column].fillna("").astype(str)
    proto_opts = ["All"] + sorted(value for value in df.get("proto", pd.Series(dtype=str)).unique() if value)
    rule_opts = ["All"] + sorted(value for value in df.get("rule", pd.Series(dtype=str)).unique() if value)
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
        filtered = filtered[filtered["msg"].fillna("").str.contains(search_txt, case=False, regex=False)]
    if len(filtered):
        group_columns = [column for column in columns if column in filtered.columns]
        filtered["timestamp"] = pd.to_datetime(filtered.get("timestamp", ""),
                                              format="mixed", errors="coerce", utc=True)
        grouped = filtered.groupby(group_columns, dropna=False, sort=False).agg(
            Occurrences=("timestamp", "size"), timestamp=("timestamp", "max"),
        ).reset_index().sort_values("timestamp", ascending=False, na_position="last")
        st.dataframe(grouped[["Occurrences", *group_columns, "timestamp"]],
                     hide_index=True, width="stretch")
    else:
        st.info("No alerts match your filters.")


def rules_page():
    if not backend.RULES_FILE.exists():
        st.error(f"Rules file not found: {backend.RULES_FILE}")
        return
    current_text = backend.read_rules()
    rows = backend.parse_rules(current_text)
    columns = backend.RULE_COLUMNS + ["_row_id"]
    table_rows = [{column: row[column] for column in columns} for row in rows]
    df_rules = pd.DataFrame(table_rows, columns=columns)
    st.caption("Add rules in the blank bottom row. To delete, select a row on the left and click the trash icon. "
               "Click Save Rules to apply changes. "
               "Options contains the message, content patterns, ICMP type/code, and other Snort conditions.")
    edited_df = st.data_editor(
        df_rules,
        num_rows="dynamic",
        hide_index=True,
        width="stretch",
        disabled=["SID", "Revision", "_row_id"],
        column_config={
            "Enabled": st.column_config.CheckboxColumn("Enabled", default=True),
            "Action": st.column_config.TextColumn("Action", default="alert"),
            "Protocol": st.column_config.SelectboxColumn("Protocol", default="UDP",
                options=list(dict.fromkeys(backend.PROTOCOLS + [row["Protocol"] for row in rows if row["Protocol"]]))),
            "Source IP": st.column_config.TextColumn("Source IP", default="any"),
            "Source port": st.column_config.TextColumn("Source port", default="any"),
            "Direction": st.column_config.SelectboxColumn("Direction", options=["->", "<>"], default="->"),
            "Destination IP": st.column_config.TextColumn("Destination IP", default="any"),
            "Destination port": st.column_config.TextColumn("Destination port", default="any"),
            "Options": st.column_config.TextColumn("Options", width="large", default='msg:"Local rule";',
                help='Full Snort options, e.g. msg:"Ping"; itype:8;  SID and revision are automatic.'),
            "SID": st.column_config.NumberColumn("SID", format="%d"),
            "Revision": st.column_config.NumberColumn("Revision", format="%d"),
            "Rule text": st.column_config.TextColumn("Rule text", width="large",
                help="Full rule for syntax that does not use the standard header.")
                if any(row["Rule text"] for row in rows) else None,
            "_row_id": None,
        },
    )
    if st.button("Save Rules", type="primary"):
        try:
            edited_rows = edited_df.astype(object).where(pd.notna(edited_df), "").to_dict(orient="records")
            new_text = backend.build_rules_text(edited_rows, rows, current_text)
            if new_text != current_text:
                backend.save_rules(new_text, expected_text=current_text)
            st.rerun()
        except (ValueError, OSError, RuntimeError) as error:
            st.error(str(error))


def main():
    st.set_page_config(page_title="Snort IDS", layout="wide")
    backend.init_db()
    st.sidebar.title("Snort IDS")
    page = st.sidebar.radio("Navigation", ["Live Traffic", "Alerts", "Rules"])
    st.title(page)
    if page == "Live Traffic":
        live_page()
    elif page == "Alerts":
        alerts_page()
    elif page == "Rules":
        rules_page()


if __name__ == "__main__":
    main()
