"""web_dashboard.py - SEGMENT 3: the HONEYPOT DASHBOARD (new design).
Run:  python web_dashboard.py      then open  http://localhost:8083
Reads web_events.jsonl written by the demo website (segment 1) and shows what attacks hit it, live.
Detection is rule-based (see demo_site.py). No pip packages needed."""
import json, os, time, collections, csv, io, datetime, threading, re, urllib.request, urllib.parse
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("DASH_PORT", "8083"))
HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "web_events.jsonl")
SEV = {"sql_injection": "High", "path_traversal": "High", "xss": "Medium", "login_bruteforce": "Medium", "recon_scan": "Low", "post_login_activity": "High", "honeytoken_access": "Critical"}
ORDER = ["Critical", "High", "Medium", "Low"]

# Indicative mapping of our detection classes to public standards (OWASP Top 10 2021, MITRE ATT&CK Enterprise).
STD = {"sql_injection": ("A03:2021 Injection", "T1190 Exploit Public-Facing Application"),
       "xss": ("A03:2021 Injection", "T1190 Exploit Public-Facing Application (closest match)"),
       "path_traversal": ("A01:2021 Broken Access Control", "T1190 Exploit Public-Facing Application"),
       "login_bruteforce": ("A07:2021 Identification and Authentication Failures", "T1110 Brute Force"),
       "recon_scan": ("A05:2021 Security Misconfiguration (probed)", "T1595 Active Scanning"),
       "post_login_activity": ("A07:2021 Identification and Authentication Failures", "T1078 Valid Accounts"),
       "honeytoken_access": ("A05:2021 Security Misconfiguration (decoy secret exposed)", "T1552.001 Unsecured Credentials: Credentials In Files")}

# What an administrator should do about each behaviour (used in the incident report).
RECS = {"login_bruteforce": "Add login rate limiting or lockout and require strong, unique admin passwords (ideally multi-factor).",
        "sql_injection": "Use parameterised queries, validate input, and put a web application firewall rule in front of the search and product pages.",
        "xss": "Encode all output, add a Content-Security-Policy header, and reject script tags in user input.",
        "path_traversal": "Never build file paths from user input; use an allow-list of file names and block '..' sequences.",
        "recon_scan": "Remove or lock hidden files and backups (.env, .git, *.sql) and restrict /admin to trusted IP addresses.",
        "post_login_activity": "End the attacker's session, review every action and upload in the admin panel, and reset all admin credentials.",
        "honeytoken_access": "Treat as a real intrusion attempt: find out how the bait was discovered and rotate any real secret with a similar name."}
LEVELS = [(70, "Critical"), (40, "High"), (20, "Medium"), (0, "Low")]

def profiles(ev):
    """One incident profile per source IP: risk score 0-100 (a transparent heuristic, not a trained model) and a plain-language report."""
    by = collections.defaultdict(list)
    for e in ev:
        if e["attack_type"] != "normal": by[e["src_ip"]].append(e)
    out = []
    for ip, es in by.items():
        c = collections.Counter(e["attack_type"] for e in es)
        guessed = sum(1 for e in es if e["attack_type"] == "login_bruteforce" and e["status"] == 200)
        uploads = sum(1 for e in es if e["attack_type"] == "post_login_activity" and e["method"] == "POST" and e["path"] == "/admin/upload")
        inj = c["sql_injection"] + c["xss"] + c["path_traversal"]
        score = (min(c["login_bruteforce"], 20) + (30 if guessed else 0) + min(inj, 10) * 3 + min(c["recon_scan"], 30) * 0.5
                 + (20 if c["post_login_activity"] else 0) + (10 if uploads else 0) + (40 if c["honeytoken_access"] else 0))
        score = int(min(100, round(score))); level = next(l for t, l in LEVELS if score >= t)
        txt = [f"{len(es)} suspicious requests from {ip} between {es[0]['t']} and {es[-1]['t']}."]
        if c["login_bruteforce"]: txt.append(f"Tried {c['login_bruteforce']} logins on the admin form" + (" and a GUESSED PASSWORD WORKED, so the admin account is taken." if guessed else "; none worked."))
        if inj: txt.append(f"Sent {inj} injection or traversal requests ({c['sql_injection']} SQL injection, {c['xss']} XSS, {c['path_traversal']} path traversal).")
        if c["recon_scan"]: txt.append(f"Probed {c['recon_scan']} sensitive paths (hidden files, backups, admin tools).")
        if c["post_login_activity"]: txt.append(f"Used the admin panel after logging in ({c['post_login_activity']} actions" + (f", {uploads} file upload attempts)." if uploads else ")."))
        if c["honeytoken_access"]: txt.append(f"Touched {c['honeytoken_access']} decoy bait item(s) holding fake secrets, which no real visitor ever opens.")
        types = [t for t in SEV if c[t]]
        out.append({"ip": ip, "score": score, "level": level, "requests": len(es), "summary": " ".join(txt),
                    "mitre": sorted({STD[t][1] for t in types}), "owasp": sorted({STD[t][0] for t in types}),
                    "actions": [RECS[t] for t in types], "counts": {t: c[t] for t in types}})
    out.sort(key=lambda r: -r["score"])
    return out

def warnings_all(allev, now):
    """Early-warning rules over the last 60 seconds, evaluated per source IP. Returns (level, message, key) for every rule that fired."""
    by_ip = collections.defaultdict(list)
    for e in allev:
        if now - e["ts"] <= 60: by_ip[e["src_ip"]].append(e)
    out = []
    for ip, es in by_ip.items():
        logins = [e for e in es if e["attack_type"] == "login_bruteforce"]
        ht = [e for e in es if e["attack_type"] == "honeytoken_access"]
        if ht: out.append(("Critical", f"DECOY BAIT touched by {ip}: {len(ht)} access(es), e.g. {unquote(ht[-1]['path'])}. No real visitor opens these, so treat it as an intrusion attempt.", "honey:" + ip))
        if any(e["status"] == 200 for e in logins):
            out.append(("Critical", f"A login SUCCEEDED with a guessed password from {ip}. Treat the admin account as compromised.", "login_ok:" + ip))
        pl = [e for e in es if e["attack_type"] == "post_login_activity"]
        if pl:
            up = sum(1 for e in pl if e["method"] == "POST" and e["path"] == "/admin/upload")
            out.append(("Critical", f"Attacker activity INSIDE the admin panel from {ip}: {len(pl)} actions" + (f", {up} file upload attempts." if up else "."), "postlogin:" + ip))
        if len(logins) >= 10: out.append(("High", f"Possible brute-force attack from {ip}: {len(logins)} login attempts in the last minute.", "brute:" + ip))
        inj = [e for e in es if e["attack_type"] in ("sql_injection", "xss", "path_traversal")]
        if len(inj) >= 5: out.append(("High", f"Active exploitation attempts from {ip}: {len(inj)} injection or traversal requests in the last minute.", "inj:" + ip))
        sc = [e for e in es if e["attack_type"] == "recon_scan"]
        if len(sc) >= 20: out.append(("Medium", f"Reconnaissance scan from {ip}: {len(sc)} probes in the last minute.", "scan:" + ip))
    rank = {"Critical": 0, "High": 1, "Medium": 2}
    out.sort(key=lambda w: rank[w[0]])
    return out

def warnings(allev, now):
    return [{"level": l, "msg": m} for l, m, _ in warnings_all(allev, now)[:3]]

def csv_safe(v):
    """Neutralise spreadsheet formula injection: attacker-controlled cells must not start with = + - @."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v

def export_events(window_min):
    ev = load(); now = time.time()
    if window_min: ev = [e for e in ev if now - e["ts"] <= window_min * 60]
    rows = []
    for e in ev:
        t = e["attack_type"]; std = STD.get(t, ("", ""))
        rows.append({"time": datetime.datetime.fromtimestamp(e["ts"]).isoformat(timespec="seconds"), "src_ip": e["src_ip"], "method": e["method"],
                     "path": unquote(e["path"]), "query": unquote(e["query"]), "user_agent": e["user_agent"], "status": e["status"],
                     "detected_as": t, "severity": SEV.get(t, "-"), "owasp_2021": std[0], "mitre_attack": std[1]})
    return rows

def load():
    ev = []
    try:
        with open(LOG, encoding="utf-8") as f:
            for line in f:
                try: ev.append(json.loads(line))
                except ValueError: pass
    except OSError: pass
    return ev

def analyze(window_min):
    allev = load(); ev = allev; now = time.time()
    if window_min: ev = [e for e in ev if now - e["ts"] <= window_min * 60]
    atk = [e for e in ev if e["attack_type"] != "normal"]
    cnt = lambda it, n=8: [[k, v] for k, v in collections.Counter(it).most_common(n) if k]
    # timeline: 30 buckets of 10 s ending now
    tl = [[0, 0] for _ in range(30)]
    for e in ev:
        i = 29 - int((now - e["ts"]) // 10)
        if 0 <= i < 30: tl[i][0 if e["attack_type"] != "normal" else 1] += 1
    # alerts: one row per attack type
    alerts = []
    for t in SEV:
        es = [e for e in atk if e["attack_type"] == t]
        if es:
            last = es[-1]; ex = unquote(last["path"] + ("?" + last["query"] if last["query"] else ""))
            alerts.append({"sev": SEV[t], "type": t, "count": len(es), "last": last["t"], "example": ex[:90], "owasp": STD[t][0], "mitre": STD[t][1]})
    alerts.sort(key=lambda a: (ORDER.index(a["sev"]), -a["count"]))
    risk = next((l for l in ORDER if any(a["sev"] == l for a in alerts)), "None")
    succeeded = sum(1 for e in atk if e["attack_type"] == "login_bruteforce" and e["status"] == 200)
    return {"total": len(ev), "attacks": len(atk), "rate": sum(1 for e in atk if now - e["ts"] <= 60),
            "ips": len({e["src_ip"] for e in atk}), "risk": risk, "succeeded": succeeded, "postlogin": sum(1 for e in atk if e["attack_type"] == "post_login_activity"), "honey": sum(1 for e in atk if e["attack_type"] == "honeytoken_access"),
            "profiles": profiles(ev)[:5],
            "types": cnt(e["attack_type"] for e in ev),
            "paths": cnt(unquote(e["path"]) for e in atk), "creds": cnt((e["username"] + " / " + e["password"]) for e in atk if e["attack_type"] == "login_bruteforce"),
            "warnings": warnings(allev, now),
            "agents": cnt(e["user_agent"] or "(none)" for e in atk), "timeline": tl, "alerts": alerts,
            "recent": [[e["t"], e["method"], unquote(e["path"] + ("?" + e["query"] if e["query"] else "")), e["attack_type"],
                        SEV.get(e["attack_type"], "-"), e["status"]] for e in ev[-16:]][::-1]}

# ================= AUTOMATED RESPONSE: Telegram alerts + simulated auto-block =================
BLOCKFILE = os.path.join(HERE, "blocked_ips.json")      # the demo website reads this file (see demo_site.is_blocked)
BLOCKLOG = os.path.join(HERE, "blocked_hits.jsonl")
TGFILE = os.path.join(HERE, "telegram.json")            # {"token": "...", "chat_id": "..."}  (never commit this file)
OUTBOX = os.path.join(HERE, "alerts_outbox.log")        # alerts are saved here when Telegram is not configured
RANK = {"Critical": 0, "High": 1, "Medium": 2}
TG_MIN = os.environ.get("TELEGRAM_MIN_LEVEL", "High"); TG_MIN = TG_MIN if TG_MIN in RANK else "High"
TG_COOLDOWN = int(os.environ.get("TELEGRAM_COOLDOWN", "120"))        # seconds before the same alert (same type, same IP) is sent again
DEF = {"autoblock": False, "threshold": 70, "ignore": {}}            # auto-block is OFF at every start (opt-in)
TG = {"sent": 0, "queued": 0, "last": "", "error": "", "keys": {}}
DLOCK = threading.Lock()

def tg_config():
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN", ""), os.environ.get("TELEGRAM_CHAT_ID", "")
    if not (token and chat):
        try:
            with open(TGFILE, encoding="utf-8") as f: c = json.load(f)
            token, chat = str(c.get("token", "")), str(c.get("chat_id", ""))
        except (OSError, ValueError): pass
    return (token, chat) if token and chat else None

def clean(t):
    """Alert text goes out as plain text: drop control characters and cap the length."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", t)[:1000]

def tg_send(text):
    cfg = tg_config()
    if not cfg: return False, "not configured"
    token, chat = cfg
    url = os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org") + "/bot" + token + "/sendMessage"
    data = urllib.parse.urlencode({"chat_id": chat, "text": clean(text), "disable_web_page_preview": "true"}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=8) as r:
            return (r.status == 200), ("sent" if r.status == 200 else f"HTTP {r.status}")
    except Exception as ex:
        return False, str(ex).replace(token, "***")[:120]          # never let the token leak into the dashboard

def tg_check():
    now = time.time()
    for lvl, msg, key in warnings_all(load()[-4000:], now):
        if RANK[lvl] > RANK[TG_MIN] or now - TG["keys"].get(key, 0) < TG_COOLDOWN: continue
        TG["keys"][key] = now; text = f"[HONEYPOT ALERT - {lvl}] {msg}"
        if tg_config():
            ok, info = tg_send(text)
            with DLOCK:
                if ok: TG["sent"] += 1; TG["last"] = time.strftime("%H:%M:%S") + " " + lvl; TG["error"] = ""
                else: TG["error"] = info
        else:
            with open(OUTBOX, "a", encoding="utf-8") as f: f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + clean(text) + "\n")
            with DLOCK: TG["queued"] += 1

def read_blocked():
    try:
        with open(BLOCKFILE, encoding="utf-8") as f: d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError): return {}

def write_blocked(d):
    tmp = BLOCKFILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(d, f)
    os.replace(tmp, BLOCKFILE)

def block_hits():
    c = collections.Counter()
    try:
        with open(BLOCKLOG, encoding="utf-8") as f:
            for line in f:
                try: c[json.loads(line)["ip"]] += 1
                except (ValueError, KeyError): pass
    except OSError: pass
    return c

def autoblock_check():
    if not DEF["autoblock"]: return
    now = time.time(); bl = read_blocked()
    ev = [e for e in load() if now - e["ts"] <= 300 and e["ts"] > DEF["ignore"].get(e["src_ip"], 0)]
    changed = False
    for p in profiles(ev):
        if p["score"] >= DEF["threshold"] and p["ip"] not in bl:
            bl[p["ip"]] = {"since": time.strftime("%H:%M:%S"), "score": p["score"]}; changed = True
    if changed: write_blocked(bl)

def defense_state():
    hits = block_hits(); bl = read_blocked()
    with DLOCK:
        tg = {"configured": bool(tg_config()), "sent": TG["sent"], "queued": TG["queued"], "last": TG["last"], "error": TG["error"], "min_level": TG_MIN}
    return {"telegram": tg, "autoblock": {"enabled": DEF["autoblock"], "threshold": DEF["threshold"],
            "blocked": [{"ip": ip, "since": v.get("since", ""), "score": v.get("score", 0), "hits": hits.get(ip, 0)} for ip, v in bl.items()]}}

def response_loop():
    while True:
        try: tg_check(); autoblock_check()
        except Exception: pass
        time.sleep(2)

PAGE = r"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Honeypot Web Dashboard</title>
<style>
:root{--bg:#0b1220;--panel:#111b2e;--line:#1f2d47;--ink:#e6edf7;--mut:#8da2c0;--acc:#14b8a6;--acc2:#38bdf8;--hi:#f43f5e;--me:#f59e0b;--lo:#38bdf8}
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--ink);font-size:16px}
header{display:flex;justify-content:space-between;align-items:center;padding:16px 32px;border-bottom:1px solid var(--line);background:linear-gradient(90deg,#0b1220,#0d2a33)}
header h1{margin:0;font-size:26px;color:#fff}header h1 b{color:var(--acc)}header small{color:#9fb4d1}
.me{display:flex;align-items:center;gap:10px;font-size:14px;line-height:1.25}.me img{width:52px;height:52px;border-radius:50%;object-fit:cover;border:2px solid var(--acc)}
.me small{font-size:12px}
main{max-width:1500px;margin:auto;padding:22px 32px}.row{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;flex:1;min-width:300px}
.card h2{margin:0 0 12px;font-size:17px;color:var(--acc2);font-weight:600}
.kl{color:var(--mut);font-size:13px;text-transform:uppercase;letter-spacing:1px}.kv{font-size:46px;font-weight:700;color:var(--acc);line-height:1.1}
select{padding:8px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font-size:15px}
.bar{display:flex;align-items:center;margin:6px 0;font-size:15px}.bar span.n{width:46%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.bar i{display:block;height:16px;background:var(--acc);border-radius:4px;margin:0 8px}.bar b{color:var(--acc2)}
.chip{display:inline-block;padding:2px 10px;border-radius:12px;font-size:13px;font-weight:700;color:#0b1220}
.Critical{background:#ff2d55}.High{background:var(--hi)}.Medium{background:var(--me)}.Low{background:var(--lo)}.None{background:#64748b}
table{width:100%;border-collapse:collapse;font-size:14px}th{text-align:left;color:var(--mut);padding:5px 8px;font-weight:600}
td{padding:5px 8px;border-top:1px solid var(--line);max-width:430px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tl{display:flex;align-items:flex-end;gap:3px;height:200px}.tl>div{flex:1;display:flex;flex-direction:column;justify-content:flex-end;min-width:4px}
.tl .a{background:var(--hi)}.tl .g{background:#3b4d6b}.donut{width:210px;height:210px;border-radius:50%;position:relative;flex:none}
.donut:after{content:"";position:absolute;inset:48px;background:var(--panel);border-radius:50%}
.dc{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;z-index:1;font-size:26px;font-weight:700;flex-direction:column}
.dc small{font-size:12px;color:var(--mut);font-weight:400}.leg div{margin:5px 0;font-size:14px;display:flex;gap:8px;align-items:center}.leg u{width:12px;height:12px;border-radius:3px;display:inline-block}
.note{color:var(--mut);font-size:13px}
#wn{position:sticky;top:0;z-index:5}.w{padding:10px 14px;border-radius:8px;margin-bottom:8px;border-left:6px solid;background:#2b1219;color:#ffe4ea;font-size:15px;box-shadow:0 2px 8px #0008}
.w.Critical{border-color:#ff2d55;background:#4a0f22}.w.High{border-color:var(--hi)}.w.Medium{border-color:var(--me);background:#2b2110;color:#ffe9c2}
.eb{margin-top:4px;background:#1f2d47;color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:6px 12px;font-size:14px;cursor:pointer}.eb:hover{background:#2a3d5e}footer{padding:22px;border-top:1px solid var(--line);color:var(--mut);font-size:14px;text-align:center}
footer a{color:var(--acc2);text-decoration:none;margin:0 8px}
</style>
<header><div><h1>Honeypot <b>Web Dashboard</b></h1><small>Intelligent Honeypot-Based Attack Detection and Analysis | live view of attacks on the demo website (localhost lab)</small></div>
<div class=me id=meb style="display:none"><img src="/me" alt="" onload="document.getElementById('meb').style.display='flex'" onerror="this.parentNode.style.display='none'"><span>Md Rizwan Karim Lam<br><small>DIU, CSE</small></span></div></header>
<main>
<div id=wn></div>
<div class=row><div class=card style="flex:none;min-width:0">Window: <select id=w onchange=tick()><option value=5>5 min<option value=15 selected>15 min<option value=60>1 hour<option value=0>All</select>
<div style="margin-top:10px"><span class=note>Download report:</span><br><button class=eb onclick="exportReport('csv')">CSV</button> <button class=eb onclick="exportReport('json')">JSON</button></div></div>
<div class=card><div class=kl>Requests to website</div><div class=kv id=k1>-</div></div>
<div class=card><div class=kl>Attacks detected</div><div class=kv id=k2 style="color:var(--hi)">-</div></div>
<div class=card><div class=kl>Attacks in last minute</div><div class=kv id=k3>-</div></div>
<div class=card><div class=kl>Threat level</div><div class=kv id=k4>-</div></div>
<div class=card><div class=kl>Logins that succeeded</div><div class=kv id=k5>-</div><div class=note>Only the planted weak login admin / admin123 works.</div></div>
<div class=card><div class=kl>Actions after login</div><div class=kv id=k6 style="color:var(--hi)">-</div><div class=note>Clicks inside the fake admin panel by someone who got in.</div></div>
<div class=card><div class=kl>Decoy bait touched</div><div class=kv id=k7 style="color:#ff2d55">-</div><div class=note>Fake secret files that no real visitor opens.</div></div></div>
<div class=row><div class=card style="flex:2"><h2>Requests over time (last 5 min, 10 s buckets)</h2><div class=tl id=tl></div>
<div class=note style="margin-top:8px"><u style="background:var(--hi);width:12px;height:12px;display:inline-block"></u> attack &nbsp; <u style="background:#3b4d6b;width:12px;height:12px;display:inline-block"></u> normal visitor</div></div>
<div class=card><h2>Request types</h2><div style="display:flex;gap:18px;align-items:center;flex-wrap:wrap"><div class=donut id=dn><div class=dc><span id=dt>0</span><small>requests</small></div></div><div class=leg id=lg></div></div></div></div>
<div class=row><div class=card style="flex:2"><h2>Alerts (rule-based, mapped to OWASP and MITRE ATT&amp;CK)</h2><table id=al></table></div><div class=card><h2>Most targeted pages</h2><div id=pp></div></div></div>
<div class=card style="margin-bottom:16px"><h2>Attacker profiles: risk score and incident report</h2><div id=pf class=note>no attackers yet</div>
<div class=note style="margin-top:10px">Risk score 0-100 is a transparent heuristic (more weight for a guessed login, actions inside the admin panel and decoy bait; capped counts for brute force, injection and scans). It is not a trained model and has not been validated.</div></div>
<div class=row>
<div class=card><h2>Telegram alerts</h2><div id=tgs class=note>loading...</div><div style="margin-top:10px"><button class=eb id=tgb>Send test message</button> <span class=note id=tgr></span></div></div>
<div class=card style="flex:2"><h2>Automatic response: auto-block (simulated)</h2>
<div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap"><button class=eb id=abb></button><span id=abs class=note></span></div>
<div class=note style="margin:8px 0">When ON, a source IP whose risk score reaches the threshold is put on the block list and the demo website answers it with HTTP 403. This is simulated: no real firewall rule is created. It is OFF by default.</div>
<table id=bl></table></div></div>
<div class=row><div class=card><h2>Credentials tried on the login form</h2><div id=cc></div></div><div class=card><h2>Attacker tools (User-Agent)</h2><div id=ua></div></div></div>
<div class=card><h2>Live request log (newest first)</h2><div style="overflow:auto"><table id=rl></table></div></div>
</main>
<footer>&copy; 2026 Rizwan Karim Lam, Daffodil International University.
<a href="https://www.linkedin.com/in/rizwan-karim-lam/" target=_blank rel=noopener>LinkedIn</a> | <a href="https://github.com/rizwankarimlam" target=_blank rel=noopener>GitHub</a></footer>
<script>
const $=id=>document.getElementById(id);
function exportReport(f){location.href='/api/export?fmt='+f+'&w='+$('w').value}
const COL={sql_injection:'#f43f5e',xss:'#f59e0b',path_traversal:'#a78bfa',login_bruteforce:'#38bdf8',recon_scan:'#14b8a6',post_login_activity:'#e879f9',honeytoken_access:'#ff2d55',normal:'#64748b'};
function bars(el,rows,colors){const m=Math.max(1,...rows.map(r=>r[1]));el.textContent='';if(!rows.length){el.textContent='no data yet';el.className='note';return}el.className='';
 rows.forEach(r=>{const d=document.createElement('div');d.className='bar';const n=document.createElement('span');n.className='n';n.textContent=r[0];n.title=r[0];
  const i=document.createElement('i');i.style.width=Math.max(4,Math.round(r[1]/m*150))+'px';if(colors&&COL[r[0]])i.style.background=COL[r[0]];const b=document.createElement('b');b.textContent=r[1];d.append(n,i,b);el.append(d)})}
function profiles(el,list){el.textContent='';if(!list.length){el.textContent='no attackers yet';el.className='note';return}el.className='';
 list.forEach(p=>{const c=document.createElement('div');c.style.cssText='border-top:1px solid var(--line);padding:12px 0';
  const h=document.createElement('div');h.style.cssText='display:flex;gap:14px;align-items:center;flex-wrap:wrap';
  const sc=document.createElement('b');sc.style.fontSize='24px';sc.textContent=p.score+'/100';
  const ip=document.createElement('span');ip.textContent=p.ip;ip.style.color='var(--acc2)';
  const bw=document.createElement('div');bw.style.cssText='flex:1;min-width:120px;max-width:300px;height:10px;background:#1f2d47;border-radius:5px';
  const bf=document.createElement('div');bf.style.cssText='height:10px;border-radius:5px;width:'+p.score+'%;background:'+(p.level==='Critical'?'#ff2d55':p.level==='High'?'#f43f5e':p.level==='Medium'?'#f59e0b':'#38bdf8');bw.append(bf);
  h.append(chip(p.level),sc,ip,bw);
  const sm=document.createElement('p');sm.style.margin='8px 0';sm.textContent=p.summary;
  const tg=document.createElement('div');tg.className='note';tg.textContent='MITRE ATT&CK: '+p.mitre.join('; ')+'  |  OWASP: '+p.owasp.join('; ');
  const ul=document.createElement('ul');ul.style.margin='6px 0 0 18px';p.actions.forEach(a=>{const li=document.createElement('li');li.textContent=a;ul.append(li)});
  const rh=document.createElement('div');rh.style.cssText='margin-top:8px;font-weight:600';rh.textContent='Recommended actions';
  c.append(h,sm,tg,rh,ul);el.append(c)})}
async function defGet(){return await (await fetch('/api/defense')).json()}
async function defPost(u){return await (await fetch(u,{method:'POST',headers:{'X-Demo':'1'}})).json()}
async function defTick(){try{const d=await defGet();const t=d.telegram,a=d.autoblock;
 const tgb=$('tgb');
 if(t.browser){$('tgs').textContent='Not available in the browser version: a bot token must never be placed in a public web page. Run the local version (start_demo.py) to try it.';tgb.style.display='none'}
 else{tgb.style.display='';$('tgs').textContent=t.configured?('ON: sending '+(t.min_level==='Critical'?'Critical':'Critical and High')+' alerts to your Telegram. Sent: '+t.sent+(t.last?'. Last: '+t.last:'')+(t.error?'. Last error: '+t.error:'')+'.'):('OFF: no bot token set, so alerts are saved to alerts_outbox.log ('+t.queued+' so far). See the README to turn it on.')}
 const ab=$('abb');ab.textContent=a.enabled?'Turn auto-block OFF':'Turn auto-block ON';ab.onclick=async()=>{await defPost('/api/autoblock?on='+(a.enabled?0:1));defTick()};
 $('abs').textContent=a.enabled?('ON: blocks an IP at risk score '+a.threshold+' or more'):'OFF';
 table($('bl'),['Blocked IP','Risk score','Blocked at','Requests refused',''],a.blocked.map(b=>[b.ip,b.score,b.since,b.hits,'']),(c,i,r)=>{if(i===4){const x=document.createElement('button');x.className='eb';x.textContent='Unblock';x.onclick=async()=>{await defPost('/api/unblock?ip='+encodeURIComponent(r[0]));defTick()};return x}return null});
 if(!a.blocked.length){const tr=document.createElement('tr');const td=document.createElement('td');td.colSpan=5;td.className='note';td.textContent='no blocked addresses';tr.append(td);$('bl').append(tr)}
}catch(e){}}
$('tgb').onclick=async()=>{$('tgr').textContent='sending...';const r=await defPost('/api/telegram_test');$('tgr').textContent=r.ok?'sent. Check Telegram.':('failed: '+r.msg)};
function chip(t){const s=document.createElement('span');s.className='chip '+t;s.textContent=t;return s}
function table(el,head,rows,fmt){el.textContent='';const h=document.createElement('tr');head.forEach(x=>{const th=document.createElement('th');th.textContent=x;h.append(th)});el.append(h);
 rows.forEach(r=>{const tr=document.createElement('tr');r.forEach((c,i)=>{const td=document.createElement('td');const f=fmt&&fmt(c,i,r);if(f instanceof Node)td.append(f);else{td.textContent=c;td.title=c}tr.append(td)});el.append(tr)})}
async function tick(){defTick();try{const s=await (await fetch('/api/data?w='+$('w').value)).json();
 $('k1').textContent=s.total;$('k2').textContent=s.attacks;$('k3').textContent=s.rate;$('k5').textContent=s.succeeded;$('k6').textContent=s.postlogin;$('k7').textContent=s.honey;
 const k4=$('k4');k4.textContent='';k4.append(chip(s.risk));k4.firstChild.style.fontSize='26px';k4.firstChild.style.padding='4px 18px';
 const mx=Math.max(1,...s.timeline.map(b=>b[0]+b[1]));$('tl').textContent='';
 s.timeline.forEach(b=>{const c=document.createElement('div');const g=document.createElement('div');g.className='g';g.style.height=(b[1]/mx*190)+'px';const a=document.createElement('div');a.className='a';a.style.height=(b[0]/mx*190)+'px';c.title=b[0]+' attacks, '+b[1]+' normal';c.append(g,a);$('tl').append(c)});
 let acc=0,tot=s.types.reduce((x,y)=>x+y[1],0),stops=[];s.types.forEach(t=>{const p=acc/Math.max(1,tot)*100;acc+=t[1];stops.push((COL[t[0]]||'#64748b')+' '+p+'% '+(acc/Math.max(1,tot)*100)+'%')});
 $('dn').style.background=tot?'conic-gradient('+stops.join(',')+')':'#1f2d47';$('dt').textContent=tot;
 $('lg').textContent='';s.types.forEach(t=>{const d=document.createElement('div');const u=document.createElement('u');u.style.background=COL[t[0]]||'#64748b';const x=document.createElement('span');x.textContent=t[0]+'  ';const b=document.createElement('b');b.textContent=t[1];d.append(u,x,b);$('lg').append(d)});
 table($('al'),['Severity','Attack type','OWASP Top 10 (2021)','MITRE ATT&CK','Count','Last seen','Example request'],s.alerts.map(a=>[a.sev,a.type,a.owasp,a.mitre,a.count,a.last,a.example]),(c,i)=>i===0?chip(c):null);
 const wn=$('wn');wn.textContent='';s.warnings.forEach(w=>{const x=document.createElement('div');x.className='w '+w.level;const b=document.createElement('b');b.textContent=w.level.toUpperCase()+' EARLY WARNING: ';x.append(b,document.createTextNode(w.msg));wn.append(x)});
 profiles($('pf'),s.profiles);bars($('pp'),s.paths);bars($('cc'),s.creds);bars($('ua'),s.agents);
 table($('rl'),['Time','Method','Request','Detected as','Severity','Status'],s.recent,(c,i)=>{if(i===3){const sp=document.createElement('span');sp.textContent=c;sp.style.color=COL[c]||'inherit';sp.style.fontWeight=600;return sp}if(i===4&&c!=='-')return chip(c);return null})
}catch(e){}}
tick();setInterval(tick,2000);
</script>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, body, ctype="application/json", code=200):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/": return self.out(PAGE, "text/html; charset=utf-8")
        if self.path.startswith("/api/data"):
            try: w = int(self.path.split("w=")[1])
            except Exception: w = 15
            return self.out(json.dumps(analyze(w)))
        if self.path.startswith("/api/export"):
            q = self.path.split("?", 1)[1] if "?" in self.path else ""
            args = dict(p.split("=", 1) for p in q.split("&") if "=" in p)
            try: w = int(args.get("w", "15"))
            except ValueError: w = 15
            rows = export_events(w); stamp = time.strftime("%Y%m%d_%H%M%S")
            if args.get("fmt") == "json":
                s = analyze(w)
                rep = {"generated_at": datetime.datetime.now().isoformat(timespec="seconds"), "window_minutes": w,
                       "summary": {"requests": s["total"], "attacks": s["attacks"], "threat_level": s["risk"], "logins_succeeded": s["succeeded"], "actions_after_login": s["postlogin"], "decoy_bait_touched": s["honey"],
                                   "by_type": [{"type": a["type"], "count": a["count"], "severity": a["sev"], "owasp_2021": a["owasp"], "mitre_attack": a["mitre"]} for a in s["alerts"]],
                                   "top_paths": s["paths"], "top_credentials": s["creds"], "early_warnings": s["warnings"], "attacker_profiles": s["profiles"]}, "events": rows}
                b = json.dumps(rep, indent=1).encode(); self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Disposition", f'attachment; filename="honeypot_report_{stamp}.json"')
            else:
                buf = io.StringIO(); cols = ["time", "src_ip", "method", "path", "query", "user_agent", "status", "detected_as", "severity", "owasp_2021", "mitre_attack"]
                wr = csv.writer(buf); wr.writerow(cols)
                for r in rows: wr.writerow([csv_safe(r[c]) for c in cols])
                b = ("\ufeff" + buf.getvalue()).encode("utf-8"); self.send_response(200); self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="honeypot_events_{stamp}.csv"')
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        if self.path.split("?")[0] == "/me":
            for name, ct in (("me.jpg", "image/jpeg"), ("me.jpeg", "image/jpeg"), ("me.png", "image/png")):
                p = os.path.join(HERE, name)
                if os.path.exists(p):
                    with open(p, "rb") as f: return self.out(f.read(), ct)
            return self.out("no photo", "text/plain", 404)
        if self.path.split("?")[0] == "/api/defense": return self.out(json.dumps(defense_state()))
        self.out("not found", "text/plain", 404)
    def do_POST(self):
        if self.headers.get("X-Demo") != "1": return self.out('{"ok":false,"msg":"forbidden"}', code=403)      # a plain cross-site form cannot set this header
        path, _, q = self.path.partition("?"); args = dict(urllib.parse.parse_qsl(q))
        if path == "/api/autoblock":
            DEF["autoblock"] = args.get("on") == "1"
            return self.out('{"ok":true}')
        if path == "/api/unblock":
            ip = args.get("ip", ""); bl = read_blocked()
            if ip in bl: del bl[ip]; write_blocked(bl)
            DEF["ignore"][ip] = time.time()                                                                # old events must not re-block it at once
            return self.out('{"ok":true}')
        if path == "/api/telegram_test":
            ok, info = tg_send("[HONEYPOT TEST] The dashboard can reach Telegram.")
            if ok:
                with DLOCK: TG["error"] = ""
            return self.out(json.dumps({"ok": ok, "msg": info}))
        self.out('{"ok":false}', code=404)

if __name__ == "__main__":
    threading.Thread(target=response_loop, daemon=True).start()
    print(f"HONEYPOT DASHBOARD (segment 3): http://localhost:{PORT}   (reads {LOG})")
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
