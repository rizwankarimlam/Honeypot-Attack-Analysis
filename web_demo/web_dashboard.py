"""web_dashboard.py - SEGMENT 3: the HONEYPOT DASHBOARD (new design).
Run:  python web_dashboard.py      then open  http://localhost:8083
Reads web_events.jsonl written by the demo website (segment 1) and shows what attacks hit it, live.
Detection is rule-based (see demo_site.py). No pip packages needed."""
import json, os, time, collections
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("DASH_PORT", "8083"))
HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "web_events.jsonl")
SEV = {"sql_injection": "High", "path_traversal": "High", "xss": "Medium", "login_bruteforce": "Medium", "recon_scan": "Low", "post_login_activity": "High"}
ORDER = ["High", "Medium", "Low"]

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
    ev = load(); now = time.time()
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
            alerts.append({"sev": SEV[t], "type": t, "count": len(es), "last": last["t"], "example": ex[:90]})
    alerts.sort(key=lambda a: (ORDER.index(a["sev"]), -a["count"]))
    risk = "High" if any(a["sev"] == "High" for a in alerts) else "Medium" if any(a["sev"] == "Medium" for a in alerts) else "Low" if alerts else "None"
    succeeded = sum(1 for e in atk if e["attack_type"] == "login_bruteforce" and e["status"] == 200)
    return {"total": len(ev), "attacks": len(atk), "rate": sum(1 for e in atk if now - e["ts"] <= 60),
            "ips": len({e["src_ip"] for e in atk}), "risk": risk, "succeeded": succeeded, "postlogin": sum(1 for e in atk if e["attack_type"] == "post_login_activity"),
            "types": cnt(e["attack_type"] for e in ev),
            "paths": cnt(unquote(e["path"]) for e in atk), "creds": cnt((e["username"] + " / " + e["password"]) for e in atk if e["attack_type"] == "login_bruteforce"),
            "agents": cnt(e["user_agent"] or "(none)" for e in atk), "timeline": tl, "alerts": alerts,
            "recent": [[e["t"], e["method"], unquote(e["path"] + ("?" + e["query"] if e["query"] else "")), e["attack_type"],
                        SEV.get(e["attack_type"], "-"), e["status"]] for e in ev[-16:]][::-1]}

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
.High{background:var(--hi)}.Medium{background:var(--me)}.Low{background:var(--lo)}.None{background:#64748b}
table{width:100%;border-collapse:collapse;font-size:14px}th{text-align:left;color:var(--mut);padding:5px 8px;font-weight:600}
td{padding:5px 8px;border-top:1px solid var(--line);max-width:430px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tl{display:flex;align-items:flex-end;gap:3px;height:200px}.tl>div{flex:1;display:flex;flex-direction:column;justify-content:flex-end;min-width:4px}
.tl .a{background:var(--hi)}.tl .g{background:#3b4d6b}.donut{width:210px;height:210px;border-radius:50%;position:relative;flex:none}
.donut:after{content:"";position:absolute;inset:48px;background:var(--panel);border-radius:50%}
.dc{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;z-index:1;font-size:26px;font-weight:700;flex-direction:column}
.dc small{font-size:12px;color:var(--mut);font-weight:400}.leg div{margin:5px 0;font-size:14px;display:flex;gap:8px;align-items:center}.leg u{width:12px;height:12px;border-radius:3px;display:inline-block}
.note{color:var(--mut);font-size:13px}footer{padding:22px;border-top:1px solid var(--line);color:var(--mut);font-size:14px;text-align:center}
footer a{color:var(--acc2);text-decoration:none;margin:0 8px}
</style>
<header><div><h1>Honeypot <b>Web Dashboard</b></h1><small>Intelligent Honeypot-Based Attack Detection and Analysis | live view of attacks on the demo website (localhost lab)</small></div>
<div class=me id=meb style="display:none"><img src="/me" alt="" onload="document.getElementById('meb').style.display='flex'" onerror="this.parentNode.style.display='none'"><span>Md Rizwan Karim Lam<br><small>DIU, CSE</small></span></div></header>
<main>
<div class=row><div class=card style="flex:none;min-width:0">Window: <select id=w onchange=tick()><option value=5>5 min<option value=15 selected>15 min<option value=60>1 hour<option value=0>All</select></div>
<div class=card><div class=kl>Requests to website</div><div class=kv id=k1>-</div></div>
<div class=card><div class=kl>Attacks detected</div><div class=kv id=k2 style="color:var(--hi)">-</div></div>
<div class=card><div class=kl>Attacks in last minute</div><div class=kv id=k3>-</div></div>
<div class=card><div class=kl>Threat level</div><div class=kv id=k4>-</div></div>
<div class=card><div class=kl>Logins that succeeded</div><div class=kv id=k5>-</div><div class=note>Only the planted weak login admin / admin123 works.</div></div>
<div class=card><div class=kl>Actions after login</div><div class=kv id=k6 style="color:var(--hi)">-</div><div class=note>Clicks inside the fake admin panel by someone who got in.</div></div></div>
<div class=row><div class=card style="flex:2"><h2>Requests over time (last 5 min, 10 s buckets)</h2><div class=tl id=tl></div>
<div class=note style="margin-top:8px"><u style="background:var(--hi);width:12px;height:12px;display:inline-block"></u> attack &nbsp; <u style="background:#3b4d6b;width:12px;height:12px;display:inline-block"></u> normal visitor</div></div>
<div class=card><h2>Request types</h2><div style="display:flex;gap:18px;align-items:center;flex-wrap:wrap"><div class=donut id=dn><div class=dc><span id=dt>0</span><small>requests</small></div></div><div class=leg id=lg></div></div></div></div>
<div class=row><div class=card style="flex:2"><h2>Alerts (rule-based)</h2><table id=al></table></div><div class=card><h2>Most targeted pages</h2><div id=pp></div></div></div>
<div class=row><div class=card><h2>Credentials tried on the login form</h2><div id=cc></div></div><div class=card><h2>Attacker tools (User-Agent)</h2><div id=ua></div></div></div>
<div class=card><h2>Live request log (newest first)</h2><div style="overflow:auto"><table id=rl></table></div></div>
</main>
<footer>&copy; 2026 Rizwan Karim Lam, Daffodil International University.
<a href="https://www.linkedin.com/in/rizwan-karim-lam/" target=_blank rel=noopener>LinkedIn</a> | <a href="https://github.com/rizwankarimlam" target=_blank rel=noopener>GitHub</a></footer>
<script>
const $=id=>document.getElementById(id);
const COL={sql_injection:'#f43f5e',xss:'#f59e0b',path_traversal:'#a78bfa',login_bruteforce:'#38bdf8',recon_scan:'#14b8a6',post_login_activity:'#e879f9',normal:'#64748b'};
function bars(el,rows,colors){const m=Math.max(1,...rows.map(r=>r[1]));el.textContent='';if(!rows.length){el.textContent='no data yet';el.className='note';return}el.className='';
 rows.forEach(r=>{const d=document.createElement('div');d.className='bar';const n=document.createElement('span');n.className='n';n.textContent=r[0];n.title=r[0];
  const i=document.createElement('i');i.style.width=Math.max(4,Math.round(r[1]/m*150))+'px';if(colors&&COL[r[0]])i.style.background=COL[r[0]];const b=document.createElement('b');b.textContent=r[1];d.append(n,i,b);el.append(d)})}
function chip(t){const s=document.createElement('span');s.className='chip '+t;s.textContent=t;return s}
function table(el,head,rows,fmt){el.textContent='';const h=document.createElement('tr');head.forEach(x=>{const th=document.createElement('th');th.textContent=x;h.append(th)});el.append(h);
 rows.forEach(r=>{const tr=document.createElement('tr');r.forEach((c,i)=>{const td=document.createElement('td');const f=fmt&&fmt(c,i,r);if(f instanceof Node)td.append(f);else{td.textContent=c;td.title=c}tr.append(td)});el.append(tr)})}
async function tick(){try{const s=await (await fetch('/api/data?w='+$('w').value)).json();
 $('k1').textContent=s.total;$('k2').textContent=s.attacks;$('k3').textContent=s.rate;$('k5').textContent=s.succeeded;$('k6').textContent=s.postlogin;
 const k4=$('k4');k4.textContent='';k4.append(chip(s.risk));k4.firstChild.style.fontSize='26px';k4.firstChild.style.padding='4px 18px';
 const mx=Math.max(1,...s.timeline.map(b=>b[0]+b[1]));$('tl').textContent='';
 s.timeline.forEach(b=>{const c=document.createElement('div');const g=document.createElement('div');g.className='g';g.style.height=(b[1]/mx*190)+'px';const a=document.createElement('div');a.className='a';a.style.height=(b[0]/mx*190)+'px';c.title=b[0]+' attacks, '+b[1]+' normal';c.append(g,a);$('tl').append(c)});
 let acc=0,tot=s.types.reduce((x,y)=>x+y[1],0),stops=[];s.types.forEach(t=>{const p=acc/Math.max(1,tot)*100;acc+=t[1];stops.push((COL[t[0]]||'#64748b')+' '+p+'% '+(acc/Math.max(1,tot)*100)+'%')});
 $('dn').style.background=tot?'conic-gradient('+stops.join(',')+')':'#1f2d47';$('dt').textContent=tot;
 $('lg').textContent='';s.types.forEach(t=>{const d=document.createElement('div');const u=document.createElement('u');u.style.background=COL[t[0]]||'#64748b';const x=document.createElement('span');x.textContent=t[0]+'  ';const b=document.createElement('b');b.textContent=t[1];d.append(u,x,b);$('lg').append(d)});
 table($('al'),['Severity','Attack type','Count','Last seen','Example request'],s.alerts.map(a=>[a.sev,a.type,a.count,a.last,a.example]),(c,i)=>i===0?chip(c):null);
 bars($('pp'),s.paths);bars($('cc'),s.creds);bars($('ua'),s.agents);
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
        if self.path.split("?")[0] == "/me":
            for name, ct in (("me.jpg", "image/jpeg"), ("me.jpeg", "image/jpeg"), ("me.png", "image/png")):
                p = os.path.join(HERE, name)
                if os.path.exists(p):
                    with open(p, "rb") as f: return self.out(f.read(), ct)
            return self.out("no photo", "text/plain", 404)
        self.out("not found", "text/plain", 404)

if __name__ == "__main__":
    print(f"HONEYPOT DASHBOARD (segment 3): http://localhost:{PORT}   (reads {LOG})")
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
