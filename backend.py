# Group A Snort-IDS
# Members: Gennadiy Ashurov, Karim Khalil, and Weijun Huang

# -- Instructions -- 
# First terminal: streamlit run ui.py
# Second terminal: python backend.py --interfaces enp13s0 lo wlp14s0
# enp13s0 is ethernet, lo is loopback, and wlp14s0 is Wi-Fi. Input only the interfaces you want snort-ids to monitor. 

import argparse
from collections import deque
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request
import uuid

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("IDS_DATABASE", BASE_DIR / ".state" / "state.sqlite3"))
RULES_FILE = BASE_DIR / "rules.rules"
SUPPORTED_VERSION = "3.13.3.0"
PACKET_LIMIT = 5000

LUA_OVERRIDES = """
ips.include = nil
ips.rules = nil
alert_json = {file=false, fields='seconds timestamp pkt_num pkt_gen proto src_addr src_port dst_addr dst_port rule msg action'}
event_queue = {max_queue=64, log=64}
packet_capture = nil
file_log = nil
log_pcap = nil
log_codecs = nil
log_hext = nil
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    packet_key TEXT NOT NULL UNIQUE,
    data TEXT NOT NULL,
    status TEXT NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS packet_groups (
    group_key TEXT PRIMARY KEY,
    last_id INTEGER NOT NULL,
    last_key TEXT NOT NULL,
    occurrences INTEGER NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS packet_groups_last_id ON packet_groups(last_id);
CREATE INDEX IF NOT EXISTS packet_groups_last_key ON packet_groups(last_key);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_key TEXT UNIQUE,
    packet_key TEXT,
    packet_id INTEGER,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_packet_key ON alerts(packet_key);
CREATE TABLE IF NOT EXISTS settings (
    name TEXT PRIMARY KEY,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    message TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL,
    updated TEXT NOT NULL
);
"""


def _now():
    return datetime.now(timezone.utc).isoformat()


def init_db(*, db_path=None):
    path = Path(db_path) if db_path is not None else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path, timeout=10) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
        for name in ("total_packets", "total_alerts"):
            db.execute("INSERT OR IGNORE INTO settings VALUES (?, '0')", (name,))
        db.execute("INSERT OR IGNORE INTO settings VALUES ('packet_groups_ready', 'false')")
        ready = db.execute("SELECT data FROM settings WHERE name='packet_groups_ready'").fetchone()[0]
        if ready == "false":
            db.row_factory = sqlite3.Row
            for row in db.execute("SELECT * FROM packets ORDER BY id").fetchall():
                _update_packet_group(db, _packet(row), new_packet=True)
            db.execute("UPDATE settings SET data='true' WHERE name='packet_groups_ready'")


@contextmanager
def _connection(db_path=None):
    path = Path(db_path) if db_path is not None else DB_PATH
    if not path.exists():
        init_db(db_path=path)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


def _increment(db, name):
    db.execute("UPDATE settings SET data = CAST(data AS INTEGER) + 1 WHERE name = ?", (name,))


def _packet(row):
    if row is None:
        return None
    data = json.loads(row["data"])
    data.update(id=row["id"], key=row["packet_key"], status=row["status"],
                alert_count=row["alert_count"])
    return data


def packet_group_key(packet):
    """Group the same directed endpoints on one interface; ignore time and status."""
    fields = ("interface", "protocol", "src_ip", "src_port", "dst_ip", "dst_port",
              "icmp_type", "icmp_code")
    values = ["" if packet.get(field) is None else str(packet[field]) for field in fields]
    return json.dumps(values, separators=(",", ":"))


def _update_packet_group(db, packet, *, new_packet):
    """Count actual packets once; inspection updates only replace the latest details."""
    key, data = packet_group_key(packet), json.dumps(packet)
    inserted = db.execute(
        """INSERT OR IGNORE INTO packet_groups(group_key,last_id,last_key,occurrences,data)
           VALUES (?,?,?,1,?)""", (key, packet["id"], packet["key"], data),
    ).rowcount
    if inserted:
        db.execute("""DELETE FROM packet_groups WHERE group_key IN
                      (SELECT group_key FROM packet_groups ORDER BY last_id DESC
                       LIMIT -1 OFFSET ?)""", (PACKET_LIMIT,))
        return
    db.execute(
        """UPDATE packet_groups SET occurrences=occurrences+?,
             data=CASE WHEN ? >= last_id THEN ? ELSE data END,
             last_key=CASE WHEN ? >= last_id THEN ? ELSE last_key END,
             last_id=MAX(last_id,?) WHERE group_key=?""",
        (int(new_packet), packet["id"], data, packet["id"], packet["key"], packet["id"], key),
    )


def _packet_group(row):
    if row is None:
        return None
    packet = json.loads(row["data"])
    packet.update(group_key=row["group_key"], id=row["last_id"], count=row["occurrences"])
    return packet


def list_packet_groups(limit=1000, *, db_path=None):
    limit = max(0, min(int(limit), PACKET_LIMIT))
    with _connection(db_path) as db:
        rows = db.execute(
            """SELECT * FROM (SELECT * FROM packet_groups ORDER BY last_id DESC LIMIT ?)
               ORDER BY last_id""", (limit,),
        ).fetchall()
        return [_packet_group(row) for row in rows]


def get_packet_group(group_key, *, db_path=None):
    with _connection(db_path) as db:
        return _packet_group(db.execute(
            "SELECT * FROM packet_groups WHERE group_key=?", (group_key,),
        ).fetchone())


def add_packet(db, record):
    """Insert a summary, or update the same packet without counting it twice."""
    data = dict(record)
    key = str(data["key"])
    if not key:
        raise ValueError("A packet needs a nonempty Snort identity.")
    status = data.get("status", "pending")
    if status not in {"pending", "no_alert", "alert", "unknown"}:
        raise ValueError("Invalid packet status")
    # Ignore late inspection updates for packets removed by Clear traffic.
    cleared = db.execute("SELECT data FROM settings WHERE name='traffic_cutoffs'").fetchone()
    if cleared:
        source, _, number = key.rpartition(":")
        if number.isdigit() and int(number) <= json.loads(cleared["data"]).get(source, -1):
            return None
    old = db.execute("SELECT * FROM packets WHERE packet_key = ?", (key,)).fetchone()
    count = db.execute("SELECT COUNT(*) FROM alerts WHERE packet_key = ?", (key,)).fetchone()[0]
    if old:
        merged = json.loads(old["data"])
        merged.update(data)
        data = merged
        count = max(count, old["alert_count"])
        if old["status"] == "alert":
            status = "alert"
    if count:
        status = "alert"
    if old:
        packet_id = old["id"]
        db.execute("UPDATE packets SET data=?, status=?, alert_count=? WHERE id=?",
                   (json.dumps(data), status, count, packet_id))
    else:
        cursor = db.execute(
            "INSERT INTO packets(packet_key,data,status,alert_count) VALUES (?,?,?,?)",
            (key, json.dumps(data), status, count))
        packet_id = cursor.lastrowid
        _increment(db, "total_packets")
        db.execute("DELETE FROM packets WHERE id <= ?", (packet_id - PACKET_LIMIT,))
    db.execute("UPDATE alerts SET packet_id=? WHERE packet_key=?", (packet_id, key))
    packet = dict(data, id=packet_id, status=status, alert_count=count)
    _update_packet_group(db, packet, new_packet=old is None)
    return packet_id


def add_alert(db, record, packet_key=None):
    """Save an alert and mark its associated packet red, if it is still retained."""
    data = dict(record)
    key = packet_key if packet_key is not None else data.get("packet_key")
    event_key = data.get("event_key")
    if event_key is not None:
        old = db.execute("SELECT id FROM alerts WHERE event_key=?", (str(event_key),)).fetchone()
        if old:
            return old["id"]
    packet = db.execute("SELECT id FROM packets WHERE packet_key=?", (key,)).fetchone()
    packet_id = packet["id"] if packet else None
    cursor = db.execute(
        "INSERT INTO alerts(event_key,packet_key,packet_id,data) VALUES (?,?,?,?)",
        (str(event_key) if event_key is not None else None, key, packet_id, json.dumps(data)))
    alert_id = cursor.lastrowid
    if packet_id is not None:
        db.execute("UPDATE packets SET status='alert', alert_count=alert_count+1 WHERE id=?",
                   (packet_id,))
    # An alert for an older occurrence must not mark the group's newest packet.
    group = db.execute("SELECT * FROM packet_groups WHERE last_key=?", (key,)).fetchone()
    if group is not None:
        latest = json.loads(group["data"])
        latest.update(status="alert", alert_count=latest.get("alert_count", 0) + 1)
        db.execute("UPDATE packet_groups SET data=? WHERE group_key=?",
                   (json.dumps(latest), group["group_key"]))
    _increment(db, "total_alerts")
    return alert_id


def list_alerts(*, db_path=None):
    with _connection(db_path) as db:
        rows = db.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
        result = []
        for row in rows:
            data = json.loads(row["data"])
            data.update(id=row["id"], packet_id=row["packet_id"], packet_key=row["packet_key"])
            result.append(data)
        return result


def clear_alerts():
    with _connection() as db:
        db.execute("DELETE FROM alerts")


def clear_traffic(*, db_path=None):
    with _connection(db_path) as db:
        db.execute("BEGIN IMMEDIATE")
        saved = db.execute("SELECT data FROM settings WHERE name='traffic_cutoffs'").fetchone()
        cutoffs = json.loads(saved["data"]) if saved else {}
        # Snort numbers packets in order for each run and worker. Remember where
        # we cleared so a delayed completion cannot bring an old packet back.
        for row in db.execute("SELECT packet_key FROM packets UNION SELECT last_key FROM packet_groups"):
            source, _, number = row[0].rpartition(":")
            if number.isdigit():
                cutoffs[source] = max(cutoffs.get(source, -1), int(number))
        db.execute("INSERT OR REPLACE INTO settings VALUES ('traffic_cutoffs', ?)",
                   (json.dumps(cutoffs),))
        db.execute("DELETE FROM packet_groups")
        db.execute("DELETE FROM packets")
        db.execute("UPDATE settings SET data='0' WHERE name='total_packets'")
        db.execute("UPDATE alerts SET packet_id=NULL")


def get_status(*, db_path=None):
    with _connection(db_path) as db:
        result = {row["name"]: json.loads(row["data"])
                  for row in db.execute("SELECT * FROM settings")}
        result.setdefault("running", False)
        result.setdefault("interfaces", [])
        return result


def set_status(*, db_path=None, **fields):
    with _connection(db_path) as db:
        for name, value in fields.items():
            db.execute("INSERT INTO settings(name,data) VALUES (?,?) "
                       "ON CONFLICT(name) DO UPDATE SET data=excluded.data",
                       (name, json.dumps(value)))


def submit_request(kind, payload, *, db_path=None):
    now = _now()
    with _connection(db_path) as db:
        cursor = db.execute("INSERT INTO requests(kind,payload,created,updated) VALUES (?,?,?,?)",
                            (kind, json.dumps(payload), now, now))
        return cursor.lastrowid


def _request(row):
    if row is None:
        return None
    result = dict(row)
    result["payload"] = json.loads(result["payload"])
    return result


def pending_requests(*, db_path=None):
    with _connection(db_path) as db:
        return [_request(row) for row in db.execute(
            "SELECT * FROM requests WHERE status='pending' ORDER BY id")]


def finish_request(request_id, status, message="", *, db_path=None):
    with _connection(db_path) as db:
        db.execute("UPDATE requests SET status=?, message=?, updated=? WHERE id=?",
                   (status, message, _now(), int(request_id)))


def mark_pending_unknown(*, db_path=None):
    with _connection(db_path) as db:
        db.execute("UPDATE packets SET status='unknown' WHERE status='pending'")
        _mark_groups_unknown(db, ("pending",))


def mark_run_unknown(run_id, *, db_path=None):
    prefix = str(run_id) + ":"
    with _connection(db_path) as db:
        db.execute("UPDATE packets SET status='unknown' "
                   "WHERE substr(packet_key, 1, ?) = ? AND status IN ('pending','no_alert')",
                   (len(prefix), prefix))
        _mark_groups_unknown(db, ("pending", "no_alert"), prefix)


def _mark_groups_unknown(db, statuses, prefix=""):
    for row in db.execute("SELECT * FROM packet_groups").fetchall():
        packet = json.loads(row["data"])
        if packet["status"] in statuses and row["last_key"].startswith(prefix):
            packet["status"] = "unknown"
            db.execute("UPDATE packet_groups SET data=? WHERE group_key=?",
                       (json.dumps(packet), row["group_key"]))


def _address(value):
    value = str(value or "any").strip()
    if value in ("*", "any"):
        return "any"
    return str(ipaddress.ip_network(value, strict=False)) if "/" in value else str(ipaddress.ip_address(value))


def _port(value):
    if value is None or str(value).strip() in ("", "*", "any"):
        return "any"
    text = str(value).strip()
    if not text.isdigit() or not 0 <= int(text) <= 65535:
        raise ValueError("Ports must be 0–65535 or any.")
    return str(int(text))


def _byte_number(value, label):
    if value is None or str(value).strip() in ("", "any", "*"):
        return None
    if not str(value).isdigit() or not 0 <= int(value) <= 255:
        raise ValueError(f"{label} must be 0–255 or blank.")
    return int(value)


def normalize_rule(rule):
    protocol = str(rule.get("protocol", "tcp")).lower()
    if protocol in ("icmpv6", "icmp6"):
        protocol = "icmp"
    if protocol not in ("tcp", "udp", "icmp", "ip"):
        raise ValueError("Rule creation supports TCP, UDP, ICMP and IP traffic.")
    direction = rule.get("direction", "->")
    if direction not in ("->", "<>"):
        raise ValueError("Direction must be -> or <>.")
    src_ip, dst_ip = _address(rule.get("src_ip")), _address(rule.get("dst_ip"))
    if src_ip != "any" and dst_ip != "any":
        if ipaddress.ip_network(src_ip).version != ipaddress.ip_network(dst_ip).version:
            raise ValueError("Source and destination must use the same IP version.")
    src_port, dst_port = _port(rule.get("src_port")), _port(rule.get("dst_port"))
    if protocol in ("icmp", "ip") and (src_port != "any" or dst_port != "any"):
        raise ValueError("ICMP and IP rules use any for both ports.")
    message = str(rule.get("message") or "Packet-derived local rule")
    if any(ord(character) < 32 for character in message):
        raise ValueError("Rule messages cannot contain control characters.")
    result = {
        "protocol": protocol, "src_ip": src_ip, "src_port": src_port,
        "direction": direction, "dst_ip": dst_ip, "dst_port": dst_port,
        "icmp_type": _byte_number(rule.get("icmp_type"), "ICMP type") if protocol == "icmp" else None,
        "icmp_code": _byte_number(rule.get("icmp_code"), "ICMP code") if protocol == "icmp" else None,
        "message": message[:160],
    }
    for field in ("sid", "rev"):
        if rule.get(field) is not None:
            result[field] = int(rule[field])
    return result


def packet_to_rule(packet):
    if not packet.get("src_ip") or not packet.get("dst_ip"):
        raise ValueError("This frame has no usable IP endpoints for a generated rule.")
    protocol = str(packet.get("protocol", "")).lower()
    if protocol not in ("tcp", "udp", "icmp", "icmpv6", "icmp6", "ip"):
        raise ValueError("Rule creation is unavailable for this protocol.")
    result = {
        "protocol": protocol, "src_ip": packet["src_ip"], "dst_ip": packet["dst_ip"],
        "src_port": packet.get("src_port"), "dst_port": packet.get("dst_port"),
        "direction": "->", "icmp_type": packet.get("icmp_type"),
        "icmp_code": packet.get("icmp_code"), "message": "Local exact endpoints rule",
    }
    if protocol not in ("tcp", "udp"):
        result["src_port"] = result["dst_port"] = "any"
    return normalize_rule(result)


def render_rule(rule):
    value = normalize_rule(rule)
    message = value["message"].replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;")
    options = [f'msg:"{message}"']
    if value["icmp_type"] is not None:
        options.append(f'itype:{value["icmp_type"]}')
    if value["icmp_code"] is not None:
        options.append(f'icode:{value["icmp_code"]}')
    options.extend([f'sid:{value["sid"]}', f'rev:{value.get("rev", 1)}'])
    header = " ".join(["alert", value["protocol"], value["src_ip"], value["src_port"],
                       value["direction"], value["dst_ip"], value["dst_port"]])
    return header + " (" + "; ".join(options) + ";)"


PROTOCOLS = ["TCP", "UDP", "ICMP", "IP"]
RULE_COLUMNS = ["Enabled", "Action", "Protocol", "Source IP", "Source port", "Direction",
                "Destination IP", "Destination port", "Options", "SID", "Revision", "Rule text"]


def parse_rules(text):
    """Put every rule in the grid; retain unusual syntax as editable full rule text."""
    rows = []
    for line_number, line in enumerate(text.splitlines()):
        stripped = line.strip()
        if not stripped:
            continue
        enabled = not stripped.startswith("#")
        parts = _rule_parts(stripped)
        if not enabled and (parts is None or parts[0].partition(" ")[0] not in
                            ("alert", "block", "drop", "log", "pass", "react", "reject", "rewrite")):
            continue
        row = dict.fromkeys(RULE_COLUMNS, "")
        row.update(Enabled=enabled, SID=None, Revision=None,
                   _row_id=line_number, _original=line)
        if parts:
            header, options = parts
            # Address and port lists may contain spaces inside brackets.
            fields = re.findall(r"!?\[[^\]]*\]|\S+", header)
            identifiers = {name: [option.partition(":")[2].strip() for option in options
                                  if option.partition(":")[0].strip() == name]
                           for name in ("sid", "rev")}
            if (len(fields) == 7 and fields[4] in ("->", "<>") and
                    all(len(values) <= 1 and all(value.isdigit() for value in values)
                        for values in identifiers.values())):
                row.update(zip(("Action", "Protocol", "Source IP", "Source port", "Direction",
                                "Destination IP", "Destination port"), fields))
                row["Protocol"] = row["Protocol"].upper()
                row["Options"] = "; ".join(option for option in options
                                          if option.partition(":")[0].strip() not in ("sid", "rev"))
                if row["Options"]:
                    row["Options"] += ";"
                row["SID"] = int(identifiers["sid"][0]) if identifiers["sid"] else None
                row["Revision"] = int(identifiers["rev"][0]) if identifiers["rev"] else 1
                rows.append(row)
                continue
        row["Rule text"] = stripped.lstrip("#").strip() if not enabled else stripped
        rows.append(row)
    return rows


def build_rules_text(edited_rows, old_rows, old_text):
    """Rebuild edited rows, keeping untouched rules and comments exactly as written."""
    old_map = {row["_row_id"]: row for row in old_rows}
    next_sid = max([1000000] + [int(sid) for sid in re.findall(r"\bsid\s*:\s*(\d+)", old_text)]) + 1
    replacements, added = {}, []
    for index, row in enumerate(edited_rows, 1):
        row_id = row.get("_row_id")
        old = old_map.get(int(row_id)) if row_id not in (None, "") else None
        if old and all(row.get(field) == old.get(field) or
                       row.get(field) in (None, "") and old.get(field) in (None, "")
                       for field in RULE_COLUMNS):
            replacements[old["_row_id"]] = old["_original"]
            continue
        enabled = row.get("Enabled") not in (False, 0)
        raw = str(row.get("Rule text") or "").strip()
        if raw:
            rule = raw
        else:
            if old and old["Rule text"]:
                raise ValueError(f"Row {index}: enter the full rule text or delete the row.")
            defaults = {"Action": "alert", "Protocol": "UDP", "Direction": "->"}
            fields = [str(row.get(field) or defaults.get(field, "any")).strip()
                      for field in RULE_COLUMNS[1:8]]
            fields[0], fields[1] = fields[0].lower(), fields[1].lower()
            fields = ["any" if field == "*" else field for field in fields]
            header = " ".join(fields)
            if len(re.findall(r"!?\[[^\]]*\]|\S+", header)) != 7 or fields[4] not in ("->", "<>"):
                raise ValueError(f"Row {index}: check the header fields and direction.")
            options = str(row.get("Options") or "").strip()
            if options and not options.endswith(";"):
                options += ";"
            parts = _rule_parts(f"{header} ({options})")
            if parts is None:
                raise ValueError(f"Row {index}: check the quotes and semicolons in Options.")
            if any(option.partition(":")[0].strip() in ("sid", "rev") for option in parts[1]):
                raise ValueError(f"Row {index}: SID and Revision are assigned automatically; leave them out of Options.")
            sid = old["SID"] if old and old["SID"] is not None else next_sid
            if sid == next_sid:
                next_sid += 1
            revision = old["Revision"] + 1 if old else 1
            rule = f"{header} ({options} sid:{sid}; rev:{revision};)"
        if "\n" in rule or "\r" in rule:
            raise ValueError(f"Row {index}: use one row per rule.")
        rule = ("" if enabled else "# ") + rule
        if old:
            replacements[old["_row_id"]] = rule
        else:
            added.append(rule)
    lines = []
    for line_number, line in enumerate(old_text.splitlines()):
        if line_number not in old_map:
            lines.append(line)
        elif line_number in replacements:
            lines.append(replacements[line_number])
    lines.extend(added)
    result = "\n".join(lines)
    return result + "\n" if added or old_text.endswith("\n") else result


def snort_settings(binary=None):
    local_binary = BASE_DIR / ".runtime" / "bin" / "snort"
    name = binary or os.environ.get("SNORT_BINARY") or (str(local_binary) if local_binary.is_file() else None) or shutil.which("snort") or "/usr/local/bin/snort"
    executable = Path(shutil.which(str(name)) or name).resolve()
    base = Path(os.environ.get("SNORT_BASE_CONFIG", executable.parent.parent / "etc/snort/snort.lua"))
    if not executable.is_file():
        raise FileNotFoundError(f"Snort not found: {executable}. Set SNORT_BINARY to the patched binary.")
    if not base.is_file():
        raise FileNotFoundError(f"Standard Snort configuration not found: {base}. Set SNORT_BASE_CONFIG.")
    env = os.environ.copy()
    env["SNORT_BASE_CONFIG"] = str(base.resolve())
    env.pop("IDS_EXPORT_SOCKET", None)
    return str(executable), env, str(base.resolve().parent)


def snort_command(rules_path, binary=None):
    executable, env, include_dir = snort_settings(binary)
    command = [executable, "-c", env["SNORT_BASE_CONFIG"], "--include-path", include_dir,
               "--lua", LUA_OVERRIDES, "-R", str(Path(rules_path).resolve())]
    return command, env


def validate_rules(text, binary=None):
    with tempfile.TemporaryDirectory(prefix="ids-validation-") as directory:
        candidate = Path(directory) / "candidate.rules"
        candidate.write_text(text, encoding="utf-8")
        command, env = snort_command(candidate, binary)
        command.append("-T")
        try:
            result = subprocess.run(command, env=env, cwd=BASE_DIR, capture_output=True,
                                    text=True, timeout=45)
        except subprocess.TimeoutExpired as error:
            raise ValueError("Snort validation timed out; no rules saved.") from error
        if result.returncode:
            raise ValueError("Snort rejected the candidate rules:\n" +
                             (result.stderr + result.stdout)[-6000:])


@contextmanager
def exclusive_lock(name):
    target = RULES_FILE if name == "rules" else DB_PATH
    identity = hashlib.sha256((str(target.resolve()) + name).encode()).hexdigest()[:20]
    path = Path(tempfile.gettempdir()) / f"snort-ids-{os.getuid()}-{identity}.lock"
    with path.open("a") as handle:
        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if name == "monitor" else 0)
        fcntl.flock(handle, flags)
        yield


def _atomic_write(path, text):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=".rules-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_rules():
    return RULES_FILE.read_text(encoding="utf-8")


def latest_change():
    with _connection() as db:
        return _request(db.execute("SELECT * FROM requests WHERE kind='rules' ORDER BY id DESC LIMIT 1").fetchone())


def _save_rules(text):
    previous = latest_change()
    old_text = read_rules()
    validate_rules(text)
    if read_rules() != old_text:
        raise ValueError("The rules file changed during validation. Reload it before saving.")
    revision = hashlib.sha256(text.encode()).hexdigest()
    # Several saves can arrive before activation. Keep the original rollback file.
    rollback_text = old_text
    if previous and previous["status"] in ("pending", "processing", "running"):
        rollback_text = previous["payload"].get("previous_rules_text", old_text)
    _atomic_write(RULES_FILE, text)
    try:
        request_id = submit_request("rules", {"revision": revision, "previous_rules_text": rollback_text})
    except Exception:
        _atomic_write(RULES_FILE, old_text)
        raise
    return {"request_id": request_id, "revision": revision, "status": "pending"}


def save_rules(text, expected_text=None):
    with exclusive_lock("rules"):
        if expected_text is not None and read_rules() != expected_text:
            raise ValueError("Rules changed since this editor was loaded. Reload before saving.")
        return _save_rules(str(text))


def _rule_parts(line):
    line = line.strip().lstrip("#").strip()
    header, separator, body = line.partition("(")
    if not separator or not body.endswith(")"):
        return None
    options, current, quoted, escaped = [], [], False, False
    for char in body[:-1]:
        if char == ";" and not quoted:
            option = "".join(current).strip()
            if option:
                options.append(option)
            current = []
        else:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\" and quoted:
                escaped = True
            elif char == '"':
                quoted = not quoted
    if quoted or "".join(current).strip():
        return None
    return (" ".join(header.split()), tuple(options))


def _match_signature(line):
    parts = _rule_parts(line)
    if parts is None:
        return None
    header, options = parts
    return header, tuple(option for option in options
                         if option.partition(":")[0].strip() not in ("msg", "sid", "rev"))


def add_rule(rule):
    value = normalize_rule(rule)
    with exclusive_lock("rules"):
        text = read_rules()
        sids = [int(number) for number in re.findall(r"\bsid\s*:\s*(\d+)", text)]
        value.update(sid=max([1000000] + sids) + 1, rev=1)
        rendered = render_rule(value)
        signature = _match_signature(rendered)
        for line in text.splitlines():
            if _match_signature(line) == signature:
                sid_options = [option for option in _rule_parts(line)[1]
                               if option.partition(":")[0].strip() == "sid"]
                sid = int(sid_options[0].partition(":")[2]) if sid_options else None
                return {"duplicate": True, "sid": sid,
                        "enabled": not line.lstrip().startswith("#")}
        result = _save_rules(text + ("" if text.endswith("\n") else "\n") + rendered + "\n")
        return dict(result, duplicate=False, sid=value["sid"])


def reject_change(request, message, fallback=None):
    with exclusive_lock("rules"):
        payload = request["payload"]
        if hashlib.sha256(read_rules().encode()).hexdigest() == payload.get("revision"):
            previous = fallback if fallback is not None else payload.get("previous_rules_text")
            if previous is not None:
                _atomic_write(RULES_FILE, previous)
        finish_request(request["id"], "failed", message)


def pending_rule_change():
    with exclusive_lock("rules"):
        latest = None
        for request in pending_requests():
            if request["kind"] != "rules":
                finish_request(request["id"], "failed", "Unknown monitor request.")
                continue
            if latest is not None:
                finish_request(latest["id"], "superseded", "Replaced by a newer saved ruleset.")
            latest = request
        if latest is None:
            return None
        text = read_rules()
        if hashlib.sha256(text.encode()).hexdigest() != latest["payload"].get("revision"):
            finish_request(latest["id"], "superseded", "The rules file has changed since this request.")
            return None
        return latest, text


def packet_key(run_id, worker, number):
    return f"{run_id}:{int(worker)}:{int(number)}"


def packet_record(message, run_id, interface):
    record = dict(message)
    record["key"] = packet_key(run_id, message["worker"], message["pkt_num"])
    record["interface"] = interface
    record["timestamp"] = datetime.fromtimestamp(
        message["seconds"] + message.get("microseconds", 0) / 1_000_000,
        timezone.utc).isoformat(timespec="microseconds")
    if record["protocol"] not in ("TCP", "UDP"):
        record["src_port"] = record["dst_port"] = None
    for field in ("icmp_type", "icmp_code"):
        if record.get(field, -1) < 0:
            record[field] = None
    return record


class Sensor:
    """Drain socket and stdout promptly; SQLite work happens in the main thread."""
    def __init__(self, interface, command, env, directory, inbox):
        self.interface = interface
        self.run_id = uuid.uuid4().hex
        self.ready = threading.Event()
        self.done = threading.Event()
        self.export_drops = 0
        self.queue_drops = 0
        self.lost_alerts = 0
        self.marked_incomplete = False
        self.capture_drops = None
        self.metadata_closed = None
        self.alert_sequence = 0
        self.diagnostics = deque(maxlen=25)
        self.inbox = inbox
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.listener.bind(str(Path(directory) / (self.run_id[:12] + ".sock")))
        self.listener.listen(1)
        self.listener.settimeout(0.2)
        env = env.copy()
        env["IDS_EXPORT_SOCKET"] = self.listener.getsockname()
        self.process = subprocess.Popen(command, env=env, cwd=BASE_DIR,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        self.threads = [threading.Thread(target=self.receive_metadata, daemon=True),
                        threading.Thread(target=self.receive_output, daemon=True)]
        for thread in self.threads:
            thread.start()

    def enqueue(self, kind, value):
        try:
            self.inbox.put_nowait((self, kind, value))
        except queue.Full:
            self.queue_drops += 1
            if kind == "alert":
                self.lost_alerts += 1

    def receive_metadata(self):
        connection = None
        try:
            while not self.done.is_set():
                try:
                    connection, _ = self.listener.accept()
                    break
                except socket.timeout:
                    if self.process.poll() is not None:
                        return
            if connection is None:
                return
            with connection:
                connection.settimeout(0.2)
                while not self.done.is_set():
                    try:
                        data = connection.recv(65536)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    message = json.loads(data)
                    self.export_drops = max(self.export_drops, message.get("export_drops", 0))
                    if message.get("kind") == "stats":
                        self.capture_drops = message.get("capture_drops")
                    if message["kind"] == "ready":
                        if message.get("schema") == 1 and message.get("snort_version") == SUPPORTED_VERSION:
                            self.ready.set()
                    elif message["kind"] == "packet":
                        self.enqueue("packet", message)
        except (OSError, ValueError) as error:
            self.diagnostics.append(f"Metadata receiver: {error}")
        finally:
            self.metadata_closed = time.monotonic()

    def receive_output(self):
        for line in self.process.stdout:
            text = line.decode("utf-8", errors="replace").strip()
            try:
                event = json.loads(text)
            except json.JSONDecodeError:
                if text:
                    self.diagnostics.append(text[-500:])
                continue
            if not isinstance(event, dict):
                continue
            if event.get("kind") == "export_final":
                self.export_drops = max(self.export_drops, event.get("export_drops", 0))
            elif event.get("kind") == "stats":
                self.capture_drops = event.get("capture_drops")
                self.export_drops = max(self.export_drops, event.get("export_drops", 0))
            elif "rule" in event:
                self.enqueue("alert", event)

    def close(self):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=5)
        for thread in self.threads:
            thread.join(timeout=1)
        self.done.set()
        self.listener.close()
        self.process.stdout.close()


class Monitor:
    def __init__(self, args):
        self.args = args
        self.inbox = queue.Queue(maxsize=20000)
        self.directory = tempfile.TemporaryDirectory(prefix="snort-ids-")
        self.sensors = []
        self.stopping = False
        self.active_text = ""
        self.active_revision = ""
        self.last_status = 0
        self.running = False
        self.previous_export_drops = 0
        self.previous_queue_drops = 0
        self.previous_capture_drops = 0
        self.capture_stats_seen = False
        self.binary, self.env, _ = snort_settings(args.snort)

    def command(self, interface, rules):
        command, _ = snort_command(rules, self.binary)
        command += ["-A", "alert_json", "-f", "-z", "1", "-k", self.args.checksum_mode]
        return command + (["-r", self.args.read] if self.args.read else ["-i", interface])

    def drain(self, limit=500):
        for sensor in self.sensors:
            if sensor.lost_alerts and not sensor.marked_incomplete:
                mark_run_unknown(sensor.run_id)
                sensor.marked_incomplete = True
        if self.inbox.empty():
            return
        # One short transaction per batch keeps rule saves and the UI responsive.
        with _connection() as db:
            db.execute("BEGIN IMMEDIATE")
            deadline = time.monotonic() + 0.1
            for _ in range(limit):
                try:
                    sensor, kind, message = self.inbox.get_nowait()
                except queue.Empty:
                    break
                if kind == "packet":
                    record = packet_record(message, sensor.run_id, sensor.interface)
                    if sensor.lost_alerts and record["status"] == "no_alert":
                        record["status"] = "unknown"
                    add_packet(db, record)
                else:
                    sensor.alert_sequence += 1
                    message["event_key"] = f"{sensor.run_id}:alert:{sensor.alert_sequence}"
                    message["interface"] = sensor.interface
                    message["src_ip"] = message.get("src_addr", "")
                    message["dst_ip"] = message.get("dst_addr", "")
                    for side in ("src", "dst"):
                        address = message[side + "_ip"]
                        port = message.get(side + "_port")
                        message[side + "_ap"] = f"[{address}]:{port}" if ":" in address and port else f"{address}:{port}" if port else address
                    message["timestamp"] = datetime.fromtimestamp(message.get("seconds", time.time()), timezone.utc).isoformat()
                    key = None
                    if message.get("ids_wire") is True:
                        key = packet_key(sensor.run_id, message["ids_worker"], message["pkt_num"])
                    message["association"] = "wire_packet" if key else "flow_or_unlinked"
                    add_alert(db, message, packet_key=key)
                if time.monotonic() >= deadline:
                    break

    def start_sensors(self, rules_text):
        runtime = Path(self.directory.name) / "runtime.rules"
        runtime.write_text(rules_text)
        set_status(running=False, phase="starting", error=None)
        interfaces = ["offline-test"] if self.args.read else self.args.interfaces
        for interface in interfaces:
            self.sensors.append(Sensor(interface, self.command(interface, runtime), self.env,
                                       self.directory.name, self.inbox))
        deadline = time.monotonic() + 15
        while not all(sensor.ready.is_set() for sensor in self.sensors):
            self.drain()
            for sensor in self.sensors:
                if sensor.process.poll() is not None and not sensor.ready.is_set():
                    sensor.threads[0].join(timeout=0.2)
                    if not sensor.ready.is_set():
                        raise RuntimeError(f"Snort failed on {sensor.interface}: " + "\n".join(sensor.diagnostics))
            if self.stopping or time.monotonic() > deadline:
                raise RuntimeError("No metadata feed confirmed. Use patched Snort 3.13.3.0; check capture permissions.")
            time.sleep(0.02)
        self.active_text = rules_text
        self.active_revision = hashlib.sha256(rules_text.encode()).hexdigest()
        self.running = True
        self.update_status(force=True)

    def stop_sensors(self):
        self.running = False
        for sensor in self.sensors:
            sensor.close()
            self.previous_export_drops += sensor.export_drops
            self.previous_queue_drops += sensor.queue_drops
            if sensor.capture_drops is not None:
                self.previous_capture_drops += sensor.capture_drops
                self.capture_stats_seen = True
        while not self.inbox.empty():
            self.drain()
        self.sensors.clear()
        mark_pending_unknown()

    def update_status(self, force=False):
        if force or time.monotonic() - self.last_status >= 1:
            set_status(running=self.running, phase="running" if self.running else "stopped",
                interfaces=[s.interface for s in self.sensors], active_revision=self.active_revision,
                snort_binary=self.binary, config_path=self.env["SNORT_BASE_CONFIG"],
                export_drops=self.previous_export_drops + sum(s.export_drops for s in self.sensors),
                queue_drops=self.previous_queue_drops + sum(s.queue_drops for s in self.sensors),
                capture_drops=(self.previous_capture_drops + sum(s.capture_drops or 0 for s in self.sensors))
                    if self.capture_stats_seen or any(s.capture_drops is not None for s in self.sensors) else None,
                heartbeat=datetime.now(timezone.utc).isoformat(), monitor_pid=os.getpid())
            self.last_status = time.monotonic()

    def requests(self):
        change = pending_rule_change()
        if change is None:
            return
        request, new_text = change
        if request["payload"]["revision"] == self.active_revision:
            finish_request(request["id"], "completed", "Rules already active on all sensors.")
            return
        try:
            validate_rules(new_text, self.binary)
        except Exception as error:
            reject_change(request, f"Validation failed; active rules unchanged: {error}", self.active_text)
            return
        previous = self.active_text
        try:
            set_status(running=False, phase="restarting", error=None)
            started = time.monotonic()
            self.stop_sensors()
            # Stopping can take time. Include saves made during that wait in this restart.
            newer = pending_rule_change()
            if newer is not None and newer[0]["id"] != request["id"]:
                request, new_text = newer
                validate_rules(new_text, self.binary)
            self.start_sensors(new_text)
            gap = round(time.monotonic() - started, 3)
            set_status(last_restart_gap_seconds=gap, error=None)
            finish_request(request["id"], "completed", f"Rules active on all sensors. Monitoring gap: {gap}s.")
        except Exception as error:
            self.stop_sensors()
            try:
                self.start_sensors(previous)
                message = f"Activation failed; previous active rules restored: {error}"
            except Exception as rollback_error:
                message = f"Activation and rollback failed: {error}; {rollback_error}"
                self.stopping = True
            set_status(error=message)
            reject_change(request, message, previous)

    def run(self):
        try:
            change = pending_rule_change()
            initial_text = change[1] if change else read_rules()
            initial_revision = hashlib.sha256(initial_text.encode()).hexdigest()
            try:
                validate_rules(initial_text, self.binary)
                self.start_sensors(initial_text)
            except Exception as error:
                for request in pending_requests():
                    if request["kind"] == "rules" and request["payload"].get("revision") == initial_revision:
                        reject_change(request, f"Startup failed; previous rules file restored: {error}")
                raise
            for request in pending_requests():
                if request["kind"] == "rules" and request["payload"].get("revision") == self.active_revision:
                    finish_request(request["id"], "completed", "Rules confirmed active on all sensors at startup.")
            while not self.stopping:
                self.requests()
                self.drain()
                for sensor in self.sensors:
                    if sensor.metadata_closed and sensor.process.poll() is None and time.monotonic() - sensor.metadata_closed > 2:
                        raise RuntimeError(f"Metadata feed disconnected on {sensor.interface}.")
                ended = [s for s in self.sensors if s.process.poll() is not None]
                if ended:
                    for sensor in ended:
                        for thread in sensor.threads:
                            thread.join(timeout=1)
                    while not self.inbox.empty():
                        self.drain()
                    if self.args.read and all(s.process.returncode == 0 for s in self.sensors):
                        break
                    raise RuntimeError("Snort stopped: " + "\n".join(ended[0].diagnostics))
                self.update_status()
                time.sleep(0.02)
        finally:
            self.stop_sensors()
            self.update_status(force=True)
            self.directory.cleanup()


EXPORTER_HEADER = r'''#ifndef STUDENT_IDS_EXPORT_H
#define STUDENT_IDS_EXPORT_H

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "detection/ips_context.h"
#include "detection/detection_engine.h"
#include "main/thread.h"
#include "packet_io/sfdaq.h"
#include "protocols/icmp4.h"
#include "protocols/packet.h"
#include "protocols/tcp.h"

namespace student_ids
{
static thread_local int socket_fd = -1;
static thread_local unsigned long long lost = 0;
static thread_local sockaddr_un destination = {};
static thread_local std::time_t last_stats = 0;

inline bool open_socket()
{
    if (socket_fd >= 0) return true;
    const char* path = std::getenv("IDS_EXPORT_SOCKET");
    if (!path || !*path || std::strlen(path) >= sizeof(destination.sun_path))
        return false;
    socket_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (socket_fd < 0) return false;
    destination.sun_family = AF_UNIX;
    std::strcpy(destination.sun_path, path);
    if (connect(socket_fd, reinterpret_cast<sockaddr*>(&destination), sizeof(destination)) < 0)
    {
        close(socket_fd);
        socket_fd = -1;
        return false;
    }
    return true;
}

inline void send_message(const char* data, size_t size)
{
    if (!open_socket()) return;
    // A slow dashboard cannot block Snort. The next event reports any loss.
    if (send(socket_fd, data, size, MSG_DONTWAIT | MSG_NOSIGNAL) < 0)
        ++lost;
}

inline void hello()
{
    char data[180];
    const int n = std::snprintf(data, sizeof(data),
        "{\"kind\":\"ready\",\"schema\":1,\"snort_version\":\"3.13.3.0\",\"worker\":%u,\"export_drops\":%llu}",
        snort::get_instance_id(), lost);
    send_message(data, n);
}

inline void statistics(bool final = false)
{
    const auto now = std::time(nullptr);
    if (!final && now == last_stats) return;
    last_stats = now;
    const DAQ_Stats_t* stats = snort::SFDAQ::get_stats();
    if (!stats) return;
    char data[240];
    const int n = std::snprintf(data, sizeof(data),
        "{\"kind\":\"stats\",\"worker\":%u,\"export_drops\":%llu,\"capture_drops\":%llu,\"capture_received\":%llu}",
        snort::get_instance_id(), lost,
        static_cast<unsigned long long>(stats->hw_packets_dropped),
        static_cast<unsigned long long>(stats->hw_packets_received));
    send_message(data, n);
    if (final) std::fprintf(stderr, "%s\n", data);
}

inline void packet(snort::Packet* p, bool completed)
{
    if (!std::getenv("IDS_EXPORT_SOCKET") || !p->pkth || p->is_cooked()) return;
    char src[64] = "", dst[64] = "", flags[16] = "";
    if (p->has_ip())
    {
        p->ptrs.ip_api.get_src()->ntop(src, sizeof(src));
        p->ptrs.ip_api.get_dst()->ntop(dst, sizeof(dst));
    }
    const char* protocol = p->is_tcp() ? "TCP" : p->is_udp() ? "UDP" :
        p->is_icmp() ? (p->is_ip6() ? "ICMPv6" : "ICMP") :
        p->has_ip() ? (p->is_ip6() ? "IPv6" : "IP") : "OTHER";
    if (p->ptrs.tcph) p->ptrs.tcph->stringify_flags(flags);
    const bool skipped = !p->has_ip() || p->disable_inspect ||
        snort::DetectionEngine::all_disabled(p) ||
        (p->packet_flags & (PKT_IGNORE | PKT_PASS_RULE)) ||
        (p->ptrs.decode_flags & (DECODE_ERR_FLAGS | DECODE_PKT_TRUST));
    const char* status = !completed ? "pending" : skipped ? "unknown" : "no_alert";
    char data[1200];
    const int n = std::snprintf(data, sizeof(data),
        "{\"kind\":\"packet\",\"worker\":%u,\"pkt_num\":%llu,"
        "\"seconds\":%lld,\"microseconds\":%ld,\"src_ip\":\"%s\",\"dst_ip\":\"%s\","
        "\"src_port\":%u,\"dst_port\":%u,\"protocol\":\"%s\",\"length\":%u,"
        "\"status\":\"%s\",\"tcp_flags\":\"%s\",\"icmp_type\":%d,\"icmp_code\":%d,"
        "\"export_drops\":%llu,\"decode_flags\":%u}",
        snort::get_instance_id(), static_cast<unsigned long long>(p->context->packet_number),
        static_cast<long long>(p->pkth->ts.tv_sec), static_cast<long>(p->pkth->ts.tv_usec),
        src, dst, p->ptrs.sp, p->ptrs.dp, protocol, p->pktlen, status, flags,
        p->ptrs.icmph ? static_cast<int>(p->ptrs.icmph->type) : -1,
        p->ptrs.icmph ? static_cast<int>(p->ptrs.icmph->code) : -1,
        lost, p->ptrs.decode_flags);
    if (n > 0 && static_cast<size_t>(n) < sizeof(data)) send_message(data, n);
    if (completed) statistics();
}

inline void finish()
{
    if (!std::getenv("IDS_EXPORT_SOCKET")) return;
    statistics(true);
    char data[100];
    const int n = std::snprintf(data, sizeof(data),
        "{\"kind\":\"finished\",\"worker\":%u,\"export_drops\":%llu}",
        snort::get_instance_id(), lost);
    send_message(data, n);
    // A full metadata socket must not hide the final cumulative loss count.
    std::fprintf(stderr, "{\"kind\":\"export_final\",\"worker\":%u,\"export_drops\":%llu}\n",
        snort::get_instance_id(), lost);
    if (socket_fd >= 0) close(socket_fd);
    socket_fd = -1;
}
}
#endif
'''

def replace_once(text, old, new):
    if new in text:
        return text
    if text.count(old) != 1:
        raise ValueError("Source differs from the supported release; refusing to patch.")
    return text.replace(old, new, 1)


def patch_snort(source):
    source = Path(source).resolve()
    cmake = (source / "CMakeLists.txt").read_text()
    version = ".".join(re.search(rf"set \(VERSION_{part} (\d+)\)", cmake)[1]
                       for part in ("MAJOR", "MINOR", "PATCH", "SUBLEVEL"))
    if version != "3.13.3.0":
        raise ValueError(f"Expected Snort 3.13.3.0, found {version}.")
    path = source / "src/main/analyzer.cc"
    text = path.read_text()
    text = text.replace('    PacketManager::thread_init();\n    student_ids::hello();',
                        '    PacketManager::thread_init();')
    edits = [
        ('#include "analyzer.h"', '#include "analyzer.h"\n#include "student_export.h"'),
        ('    PacketManager::decode(p, pkthdr, data, data_len, false, retry);',
         '    PacketManager::decode(p, pkthdr, data, data_len, false, retry);\n    student_ids::packet(p, false);'),
        ('        p->pkth = nullptr;  // No longer avail after finalize_message.',
         '        student_ids::packet(p, true);\n        p->pkth = nullptr;  // No longer avail after finalize_message.'),
        ('        set_state(State::RUNNING);\n}',
         '        set_state(State::RUNNING);\n    student_ids::hello();\n}'),
        ('void Analyzer::term()\n{', 'void Analyzer::term()\n{\n    student_ids::finish();'),
    ]
    for old, new in edits:
        text = replace_once(text, old, new)
    alert_path = source / "src/loggers/alert_json.cc"
    alert = alert_path.read_text()
    alert = replace_once(alert, '#include "log/text_log.h"',
                         '#include "log/text_log.h"\n#include "main/thread.h"')
    old = '    TextLog_Print(json_log, STDu64, a.pkt->context->packet_number);'
    new = old + '''
    if (std::getenv("IDS_EXPORT_SOCKET"))
        TextLog_Print(json_log, ", \\\"ids_wire\\\" : %s, \\\"ids_worker\\\" : %u",
            a.pkt->context->wire_packet ? "true" : "false", get_instance_id());'''
    alert = replace_once(alert, old, new)
    appid_path = source / "src/network_inspectors/appid/appid_debug.cc"
    appid = appid_path.read_text()
    signature = 'void appid_log(const Packet* p, const uint8_t log_level, const char* format, ...)'
    if 'inline ' + signature in appid:
        appid = appid.replace('inline ' + signature, signature, 1)
    elif signature not in appid:
        raise ValueError("Unsupported appid_log definition; refusing to patch.")
    path.write_text(text)
    alert_path.write_text(alert)
    appid_path.write_text(appid)
    path.with_name("student_export.h").write_text(EXPORTER_HEADER)
    print(f"Installed IDS metadata hook in Snort {version}: {source}")


SOURCES = {
    "libdaq-3.0.29": (
        "https://github.com/snort3/libdaq/archive/refs/tags/v3.0.29.tar.gz",
        "136deba78d195163687eb71a6dc81b725c27fde7765b7ef70eb741c371e887a8"),
    "snort3-3.13.3.0": (
        "https://github.com/snort3/snort3/archive/refs/tags/3.13.3.0.tar.gz",
        "4fd9c7a7b5c9a705d6026c9819f18d51220ed9b72debb3e1dd6163c805b3c992"),
}


def source_tree(name, directory):
    url, expected_hash = SOURCES[name]
    archive = directory / (name + ".tar.gz")
    if not archive.exists():
        print(f"Downloading {name} from the official Snort repository", flush=True)
        urllib.request.urlretrieve(url, archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected_hash:
        raise RuntimeError(f"Checksum mismatch for {archive}. Remove it and retry.")
    source = directory / name
    if not source.exists():
        with tarfile.open(archive) as tar:
            tar.extractall(directory, filter="data")
    return source


def build_snort(prefix, jobs):
    prefix = Path(prefix).resolve()
    sources = prefix / "src"
    sources.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ)
    environment["PKG_CONFIG_PATH"] = str(prefix / "lib/pkgconfig") + ":" + environment.get("PKG_CONFIG_PATH", "")

    def run(command, cwd):
        print("Running:", " ".join(map(str, command)), flush=True)
        subprocess.run([str(value) for value in command], cwd=cwd, env=environment, check=True)

    daq = source_tree("libdaq-3.0.29", sources)
    run(["./bootstrap"], daq)
    run(["./configure", f"--prefix={prefix}"], daq)
    run(["make", f"-j{jobs}"], daq)
    run(["make", "install"], daq)
    snort = source_tree("snort3-3.13.3.0", sources)
    patch_snort(snort)
    run(["cmake", "-S", snort, "-B", snort / "build",
         "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_INSTALL_PREFIX={prefix}",
         f"-DCMAKE_PREFIX_PATH={prefix}",
         f"-DCMAKE_INSTALL_RPATH={prefix / 'lib'};{prefix / 'lib64'}"], BASE_DIR)
    run(["cmake", "--build", snort / "build", "--parallel", jobs], BASE_DIR)
    run(["cmake", "--install", snort / "build"], BASE_DIR)
    print(f"Built {prefix / 'bin/snort'}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Monitor network traffic with Snort.")
    parser.add_argument("--interfaces", nargs="+", help="Explicit interface names, e.g. enp3s0 lo")
    parser.add_argument("--list-interfaces", action="store_true")
    parser.add_argument("--snort", help="Patched Snort 3.13.3.0 executable")
    parser.add_argument("--read", help="Read an existing PCAP for offline testing; never records live traffic")
    parser.add_argument("--checksum-mode", choices=["all", "none"], default="all")
    parser.add_argument("--build-snort", action="store_true", help="Download and build the pinned engine locally")
    parser.add_argument("--prefix", type=Path, default=BASE_DIR / ".runtime", help="Local build/install directory")
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 2, 4), help="Parallel build jobs")
    args = parser.parse_args(argv)
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")
    if args.build_snort:
        build_snort(args.prefix, args.jobs)
        return 0
    if args.list_interfaces:
        for _, name in socket.if_nameindex():
            print(name)
        return 0
    if not args.interfaces and not args.read:
        parser.error("Choose --interfaces or --read. Use --list-interfaces to see names.")
    if args.interfaces and args.read:
        parser.error("--interfaces and --read are mutually exclusive.")
    if args.interfaces:
        available = {name for _, name in socket.if_nameindex()}
        if len(set(args.interfaces)) != len(args.interfaces) or set(args.interfaces) - available:
            parser.error("Interfaces must be distinct names from --list-interfaces.")
    if os.geteuid() == 0:
        parser.error("Run as your normal user; grant capture capabilities to Snort only.")
    init_db()
    try:
        with exclusive_lock("monitor"):
            mark_pending_unknown()
            monitor = Monitor(args)

            def stop(_signal, _frame):
                monitor.stopping = True

            signal.signal(signal.SIGINT, stop)
            signal.signal(signal.SIGTERM, stop)
            monitor.run()
    except BlockingIOError:
        parser.error("Another monitor is using this database.")
    except Exception as error:
        set_status(running=False, phase="failed", error=str(error), heartbeat=_now())
        print(f"Monitor failed: {error}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
