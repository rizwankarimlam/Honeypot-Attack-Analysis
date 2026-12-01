"""
cowrie_parser.py - convert Cowrie JSON-lines logs (cowrie.json) into ONE ROW PER SESSION.

Usage:  python cowrie_parser.py cowrie.json [more.json ...] -o sessions.csv
Optional: --geoip GeoLite2-Country.mmdb  (adds src_country if the 'geoip2' package is installed)
"""
import json, sys, argparse, re, math
from collections import defaultdict, Counter
import pandas as pd

RECON   = re.compile(r"\b(uname|whoami|id|cat\s+/proc|lscpu|nproc|free|uptime|ifconfig|ip\s+a|w|ps|ls|pwd|hostname|lsb_release|cat\s+/etc)\b")
DOWNLD  = re.compile(r"\b(wget|curl|tftp|ftpget|busybox\s+wget)\b")
PERSIST = re.compile(r"(authorized_keys|crontab|/etc/rc\.local|systemctl\s+enable|\.bashrc|useradd|chpasswd|(?<![/\w])passwd\b)")   # NOT "cat /etc/passwd" (that is recon)
EXEC    = re.compile(r"(chmod\s+[+0-7ux]+|\./\S+|sh\s+\S+\.sh|bash\s+\S+\.sh|nohup)")
MINER   = re.compile(r"(xmrig|minerd|stratum|monero)", re.I)

def entropy(s):
    if not s: return 0.0
    c = Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())

def _flatten(obj):
    """Yield flat event dicts. Handles: a flat event; or CyberLab nesting {session_id: [event, ...]}."""
    if isinstance(obj, dict):
        if "eventid" in obj: yield obj
        else:
            for sid, v in obj.items():
                if isinstance(v, list):
                    for e in v:
                        if isinstance(e, dict):
                            e.setdefault("session_id", sid); yield e

def iter_events(path):
    """Yield event dicts from raw cowrie.json (JSON lines), .gz files, a JSON array, or the nested CyberLab layout."""
    import gzip
    op = gzip.open if str(path).endswith(".gz") else open
    with op(path, "rt", encoding="utf-8", errors="replace") as fh:
        head = fh.read(1); fh.seek(0)
        if head == "[":
            try: data = json.load(fh)
            except json.JSONDecodeError: return
            for item in data:
                yield from _flatten(item)
            return
        for line in fh:
            line = line.strip()
            if not line: continue
            try: obj = json.loads(line)
            except json.JSONDecodeError: continue
            yield from _flatten(obj)

def _get(e, *keys):
    for k in keys:
        v = e.get(k)
        if v not in (None, ""): return v
    return None

def parse(paths):
    """Works with raw Cowrie logs AND the CyberLab/Zenodo format (session_id, src_ip_identifier, ssh_client_version,
    commands inside 'message' as 'CMD: ...')."""
    S = defaultdict(lambda: dict(logins=[], cmds=[], cmds_alt=[], downloads=0, uploads=0, tunnel_req=0, tunnel_data=0, pubkey=0))
    simulated = False
    for p in paths:
        for e in iter_events(p):
            if not isinstance(e, dict): continue
            if e.get("_simulated"): simulated = True
            sid = _get(e, "session", "session_id")
            if not sid: continue
            s = S[sid]; ev = e.get("eventid", "")
            ts = pd.to_datetime(e.get("timestamp"), utc=True, errors="coerce")
            ip = _get(e, "src_ip", "src_ip_identifier")
            if ip and "src_ip" not in s: s["src_ip"] = ip
            if pd.notna(ts) and (s.get("start") is None or ts < s["start"]): s["start"] = ts
            if e.get("dst_port") is not None and "dst_port" not in s: s["dst_port"] = e.get("dst_port")
            cv = _get(e, "ssh_client_version")
            if cv and "client_version" not in s: s["client_version"] = str(cv)
            cc = _get(e, "geolocation_data/country_code2")
            if cc and "country" not in s: s["country"] = cc
            if ev == "cowrie.client.version":
                s["client_version"] = str(e.get("version", s.get("client_version", "unknown")))
            elif ev == "cowrie.client.kex":
                s["hassh"] = e.get("hassh")
            elif ev in ("cowrie.login.failed", "cowrie.login.success"):
                s["logins"].append((ts, e.get("username"), e.get("password"), ev.endswith("success")))
            elif ev == "cowrie.command.input":
                cmd = e.get("input")
                if cmd is None:
                    m = str(e.get("message", ""))
                    cmd = m[4:].strip() if m.startswith("CMD:") else m
                s["cmds"].append((ts, cmd))
            elif ev in ("cowrie.command.success", "cowrie.command.failed"):      # Cowrie 1.x logs commands this way
                m = str(e.get("message", "")); m = m.split(": ", 1)[1] if ": " in m else m
                s["cmds_alt"].append((ts, m.strip()))
            elif ev == "cowrie.direct-tcpip.request":
                s["tunnel_req"] += 1
            elif ev == "cowrie.direct-tcpip.data":
                s["tunnel_data"] += 1
            elif ev == "cowrie.client.fingerprint":
                s["pubkey"] += 1
            elif ev == "cowrie.session.file_download":
                s["downloads"] += 1
            elif ev == "cowrie.session.file_upload":
                s["uploads"] += 1
            elif ev == "cowrie.session.closed":
                s["duration"] = float(e.get("duration", 0) or 0) or float(e.get("duration_ms", 0) or 0) / 1000.0   # newer Cowrie logs milliseconds
    rows = []
    for sid, s in S.items():
        if "src_ip" not in s: continue
        lg = s["logins"]; cm = s["cmds"] or s["cmds_alt"]
        ok = [l for l in lg if l[3]]
        times = sorted(l[0] for l in lg if pd.notna(l[0]))
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        text = " ; ".join(c[1] for c in cm)
        rows.append(dict(
            session=sid, src_ip=s["src_ip"], start=s.get("start"), dst_port=s.get("dst_port", 0),
            duration=s.get("duration", 0.0), hour=(s["start"].hour if pd.notna(s.get("start")) else None),
            client_version=s.get("client_version", "unknown"), src_country=s.get("country", None), hassh=s.get("hassh", "unknown"),
            n_login_attempts=len(lg), n_login_failed=len(lg) - len(ok), login_success=int(len(ok) > 0),
            n_unique_users=len({l[1] for l in lg}), n_unique_passwords=len({l[2] for l in lg}),
            mean_login_gap=(sum(gaps) / len(gaps) if gaps else 0.0), min_login_gap=(min(gaps) if gaps else 0.0),
            tried_root=int(any(l[1] == "root" for l in lg)),
            n_commands=len(cm), n_unique_commands=len({c[1] for c in cm}), cmd_entropy=entropy(text),
            has_recon=int(bool(RECON.search(text))), has_download_cmd=int(bool(DOWNLD.search(text))),
            has_persistence=int(bool(PERSIST.search(text))), has_exec=int(bool(EXEC.search(text))),
            has_miner=int(bool(MINER.search(text))),
            n_file_downloads=s["downloads"], n_file_uploads=s["uploads"],
            n_tunnel_requests=s["tunnel_req"], n_tunnel_data=s["tunnel_data"], n_pubkey_attempts=s["pubkey"]))
    df = pd.DataFrame(rows).sort_values("start").reset_index(drop=True)
    # IP-history features: how many sessions this IP produced BEFORE the current one (no look-ahead)
    df["ip_prior_sessions"] = df.groupby("src_ip").cumcount()
    df["simulated"] = simulated
    return df

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("logs", nargs="+")
    ap.add_argument("-o", "--out", default="sessions.csv"); ap.add_argument("--geoip")
    a = ap.parse_args()
    df = parse(a.logs)
    if a.geoip:
        try:
            import geoip2.database
            r = geoip2.database.Reader(a.geoip)
            def cc(ip):
                try: return r.country(ip).country.iso_code
                except Exception: return "ZZ"
            df["src_country"] = df.src_ip.map(cc)
        except ImportError:
            print("geoip2 not installed -> skipping country")
    df.to_csv(a.out, index=False)
    print(f"{len(df)} sessions written to {a.out}")
    if df["simulated"].any():
        print("!!! WARNING: input contains SIMULATED events. Do NOT report results from this as real attack data. !!!")
