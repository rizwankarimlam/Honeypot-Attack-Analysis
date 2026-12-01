"""Live demo page for the Cowrie lab.  Run from the lab folder:  python live_demo.py
Opens http://localhost:8000  (only reachable from this PC).
Button -> runs the attacker simulator in Docker; charts update from Elasticsearch every 3 s.
Needs only Python 3 (no pip installs). Docker lab must already be running."""
import json, os, subprocess, threading, time, urllib.request, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ES = os.environ.get("ES_URL", "http://127.0.0.1:9200")
# talk to localhost directly: ignore any Windows/system proxy or VPN settings
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PORT = int(os.environ.get("PORT", "8000"))
HERE = os.path.dirname(os.path.abspath(__file__))
MODEL = {"m": None, "err": None}
def predict(d):
    """Pure-Python Random Forest (no numpy/sklearn needed): reads model_full.json"""
    if MODEL["m"] is None and MODEL["err"] is None:
        try:
            with open(os.path.join(HERE, "model_full.json")) as f:
                MODEL["m"] = json.load(f)
        except Exception as e:
            MODEL["err"] = "Model not available: %s (model_full.json must be in this folder)" % e
    if MODEL["err"]: return {"error": MODEL["err"]}
    M = MODEL["m"]
    x = [max(0.0, float(d.get(f, 0) or 0)) for f in M["feats"]]
    tot = [0.0] * len(M["classes"])
    for t in M["trees"]:
        i = 0
        while t["l"][i] != -1:
            i = t["l"][i] if x[t["f"][i]] <= t["t"][i] else t["r"][i]
        for k, v in enumerate(t["v"][i]): tot[k] += v
    n = len(M["trees"]); out = sorted(zip(M["classes"], [v / n for v in tot]), key=lambda z: -z[1])
    return {"label": out[0][0], "conf": round(out[0][1] * 100, 1),
            "probs": [[c, round(v * 100, 1)] for c, v in out if v > 0.005]}

state = {"running": False, "log": [], "done": 0, "total": 0}
lock = threading.Lock()

def es_stats(minutes):
    q = {"size": 0, "track_total_hits": True,
         "query": {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}},
         "aggs": {
             "types": {"terms": {"field": "eventid.keyword", "size": 8}},
             "time": {"date_histogram": {"field": "@timestamp", "fixed_interval": "30s"}},
             "cmds": {"terms": {"field": "input.keyword", "size": 8}},
             "pws": {"terms": {"field": "password.keyword", "size": 8}},
             "sessions": {"cardinality": {"field": "session.keyword"}}}}
    req = urllib.request.Request(f"{ES}/cowrie-*/_search", data=json.dumps(q).encode(),
                                 headers={"Content-Type": "application/json"})
    with OPENER.open(req, timeout=10) as r:
        d = json.load(r)
    a = d.get("aggregations") or {}          # missing while the index is still starting up
    b = lambda k: [[x["key"], x["doc_count"]] for x in a.get(k, {}).get("buckets", [])]
    return {"events": d.get("hits", {}).get("total", {}).get("value", 0),
            "sessions": a.get("sessions", {}).get("value", 0),
            "types": b("types"), "cmds": b("cmds"), "pws": b("pws"),
            "time": [[x["key_as_string"][11:19] if "key_as_string" in x else x["key"], x["doc_count"]]
                     for x in a.get("time", {}).get("buckets", [])]}

def run_attack(n):
    with lock:
        if state["running"]:
            return False
        state.update(running=True, log=[], done=0, total=n)
    def worker():
        env = dict(os.environ, SESSIONS=str(n))
        try:
            p = subprocess.Popen(["docker", "compose", "run", "--rm", "attacker"], cwd=HERE, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in p.stdout:
                line = line.rstrip()
                if line.startswith("["):
                    try: state["done"] = int(line[1:line.index("/")])
                    except ValueError: pass
                state["log"] = (state["log"] + [line])[-400:]
            p.wait()
        except Exception as e:
            state["log"] = state["log"] + [f"ERROR: {e}"]
        finally:
            state["running"] = False
    threading.Thread(target=worker, daemon=True).start()
    return True

PAGE = r"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Cowrie Honeypot - Live Demo</title>
<style>
:root{--bg:#0b1220;--panel:#111b2e;--line:#1f2d47;--ink:#e6edf7;--mut:#8da2c0;--acc:#14b8a6;--acc2:#38bdf8;--bar:#14b8a6;--btn:#0ea5a4;--pre:#050a14;--pretx:#4ade80}
body.light{--bg:#f3f6fa;--panel:#fff;--line:#d9e1ec;--ink:#14213d;--mut:#5b6b82;--acc:#0f766e;--acc2:#0369a1;--bar:#0f9488;--btn:#0f766e;--pre:#0f172a;--pretx:#86efac}
*{box-sizing:border-box}
body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--ink);font-size:16px}
header{display:flex;justify-content:space-between;align-items:center;padding:18px 32px;border-bottom:1px solid var(--line);background:linear-gradient(90deg,#0b1220,#0d2a33)}
body.light header{background:linear-gradient(90deg,#0f172a,#115e59)}
header h1{font-size:26px;margin:0;color:#fff;letter-spacing:.3px}header h1 b{color:var(--acc)}
header small{color:#9fb4d1;font-size:14px}
.hr{display:flex;align-items:center;gap:16px}
.me{display:flex;align-items:center;gap:10px;color:#e6edf7;font-size:14px;line-height:1.25}
.me img{width:52px;height:52px;border-radius:50%;object-fit:cover;border:2px solid var(--acc)}
.me small{color:#9fb4d1;font-size:12px}
#theme{background:transparent;border:1px solid #3b4d6b;color:#cfe0f5;border-radius:8px;padding:8px 14px;font-size:14px;cursor:pointer}
main{padding:22px 32px;max-width:1500px;margin:auto}
.row{display:flex;gap:18px;flex-wrap:wrap;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;flex:1;min-width:320px}
.card h2{font-size:17px;margin:0 0 12px;color:var(--acc2);font-weight:600}
.kpi{font-size:48px;font-weight:700;color:var(--acc);line-height:1.1}.kpil{color:var(--mut);font-size:14px;text-transform:uppercase;letter-spacing:1px}
button#go{background:var(--btn);color:#fff;border:0;border-radius:8px;padding:12px 26px;font-size:17px;font-weight:600;cursor:pointer}
button#go:disabled{background:#475569;cursor:default}
select,input{padding:10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font-size:16px}
canvas{width:100%;height:280px}
pre{background:var(--pre);color:var(--pretx);padding:12px;border-radius:8px;font-size:14px;height:260px;overflow:auto;margin:12px 0 0}
.bar{display:flex;align-items:center;margin:6px 0;font-size:15px}.bar span.n{width:44%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--ink)}
.bar i{display:block;height:18px;background:var(--bar);border-radius:4px;margin:0 8px}.bar b{color:var(--acc2)}
.note{font-size:13px;color:var(--mut);margin-top:6px}
.donutwrap{display:flex;align-items:center;gap:18px;flex-wrap:wrap}.donutwrap canvas{width:230px;height:230px}
.leg div{font-size:14px;margin:4px 0;display:flex;align-items:center;gap:8px}.leg u{width:12px;height:12px;border-radius:3px;display:inline-block}
.flow text{fill:var(--ink);font-size:14px}.flow rect{fill:var(--bg);stroke:var(--acc);stroke-width:1.5}.flow path{stroke:var(--mut);stroke-width:2;fill:none}
footer{padding:22px 32px;border-top:1px solid var(--line);color:var(--mut);font-size:14px;text-align:center}
footer a{color:var(--acc2);text-decoration:none;margin:0 8px}footer a:hover{text-decoration:underline}
</style>
<header><div><h1>Cowrie <b>Honeypot</b> Lab - Live Demo</h1>
<small>Intelligent Honeypot-Based Network Attack Detection and Analysis | simulated attacker traffic, isolated lab (no Internet exposure)</small></div>
<div class=hr><div class=me id=meb style="display:none"><img id=me src="/me" alt="Rizwan Karim Lam" onload="$('meb').style.display='flex'" onerror="this.parentNode.style.display='none'"><span>Md Rizwan Karim Lam<br><small>DIU, CSE</small></span></div>
<button id=theme onclick=toggle()>Light / Dark</button></div></header>
<main>
<div class=card style="margin-bottom:18px"><h2>1. Launch simulated attacks</h2>
Sessions: <input id=n type=number value=60 min=10 max=300 style="width:90px">
<button id=go onclick=launch()>Run attack simulator</button>
&nbsp; Window: <select id=win onchange=tick()><option value=15>15 min<option value=30 selected>30 min<option value=60>1 hour<option value=1440>24 hours</select>
<div class=note id=msg></div><pre id=log>(waiting)</pre></div>
<div class=row>
<div class=card><div class=kpil>Events</div><div class=kpi id=k1>-</div></div>
<div class=card><div class=kpil>Honeypot sessions</div><div class=kpi id=k2>-</div></div>
<div class=card><div class=kpil>Attack progress</div><div class=kpi id=k3>-</div></div></div>
<div class=row><div class=card style="flex:2"><h2>Events over time (30 s buckets)</h2><canvas id=c1></canvas></div>
<div class=card><h2>Event types</h2><div class=donutwrap><canvas id=c2 width=230 height=230></canvas><div class=leg id=leg></div></div></div></div>
<div class=row><div class=card><h2>Top commands executed</h2><div id=b2></div></div>
<div class=card><h2>Top passwords attempted</h2><div id=b3></div></div></div>
<div class=card style="margin-bottom:18px"><h2>2. Try the ML model yourself</h2>
<div class=note style="margin:0 0 10px">Type what a session did, or click an example. The trained model returns the attack type. (Demo model, trained on 222,767 real CyberLab sessions.)</div>
<div id=ex style="margin-bottom:12px"></div>
<div id=fm style="display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px"></div>
<div style="margin-top:14px"><button id=pr onclick=predictNow() style="background:var(--btn);color:#fff;border:0;border-radius:8px;padding:12px 26px;font-size:17px;font-weight:600;cursor:pointer">Predict attack type</button></div>
<div id=res style="margin-top:14px"></div></div>
<div class=card><h2>System architecture</h2>
<svg class=flow viewBox="0 0 1100 120" width="100%"><defs><marker id=ar markerWidth=10 markerHeight=10 refX=8 refY=3 orient=auto><path d="M0,0 L0,6 L9,3 z" fill="#8da2c0" stroke=none /></marker></defs>
<rect x=5 y=35 width=170 height=50 rx=8 /><text x=90 y=65 text-anchor=middle>Attacker simulator</text>
<rect x=215 y=35 width=170 height=50 rx=8 /><text x=300 y=65 text-anchor=middle>Cowrie SSH honeypot</text>
<rect x=425 y=35 width=130 height=50 rx=8 /><text x=490 y=65 text-anchor=middle>Logstash</text>
<rect x=605 y=35 width=150 height=50 rx=8 /><text x=680 y=65 text-anchor=middle>Elasticsearch</text>
<rect x=805 y=10 width=130 height=45 rx=8 /><text x=870 y=38 text-anchor=middle>Kibana</text>
<rect x=805 y=65 width=130 height=45 rx=8 /><text x=870 y=93 text-anchor=middle>This page</text>
<rect x=960 y=35 width=130 height=50 rx=8 /><text x=1025 y=65 text-anchor=middle>ML analysis</text>
<path d="M175 60 L212 60" marker-end="url(#ar)"/><path d="M385 60 L422 60" marker-end="url(#ar)"/><path d="M555 60 L602 60" marker-end="url(#ar)"/>
<path d="M755 50 L802 35" marker-end="url(#ar)"/><path d="M755 70 L802 88" marker-end="url(#ar)"/><path d="M935 60 L957 60" marker-end="url(#ar)" stroke-dasharray="4 4"/></svg>
<div class=note>Dashed arrow: offline ML evaluation on 222,767 real CyberLab sessions (separate from this live lab demo).</div></div>
<div class=note style="margin-top:12px">Data source: Cowrie -> Logstash -> Elasticsearch (live). Lab traffic is simulated; real-attack results come from the public CyberLab dataset.</div>
</main>
<footer>&copy; 2026 Rizwan Karim Lam, Daffodil International University.
<a href="https://www.linkedin.com/in/rizwan-karim-lam/" target=_blank rel=noopener>LinkedIn</a> |
<a href="https://github.com/rizwankarimlam" target=_blank rel=noopener>GitHub</a></footer>
<script>
const $=id=>document.getElementById(id);
const COL=['#14b8a6','#38bdf8','#a78bfa','#f59e0b','#f43f5e','#84cc16','#22d3ee','#fb7185'];
function css(v){return getComputedStyle(document.body).getPropertyValue(v).trim()}
try{if(localStorage.getItem('theme')==='light')document.body.classList.add('light')}catch(e){}
function toggle(){document.body.classList.toggle('light');try{localStorage.setItem('theme',document.body.classList.contains('light')?'light':'dark')}catch(e){};tick()}
function bars(el,rows){const m=Math.max(1,...rows.map(r=>r[1]));el.innerHTML=rows.length?rows.map(r=>
 `<div class=bar><span class=n title="${r[0]}">${r[0]}</span><i style="width:${Math.round(r[1]/m*36)}%"></i><b>${r[1]}</b></div>`).join(''):'<span class=note>no data in this window</span>'}
function line(rows){const c=$('c1'),r=devicePixelRatio||1,w=c.clientWidth,h=c.clientHeight;c.width=w*r;c.height=h*r;
 const x=c.getContext('2d');x.scale(r,r);x.clearRect(0,0,w,h);const mut=css('--mut');
 if(!rows.length){x.fillStyle=mut;x.font='15px sans-serif';x.fillText('no data in this window',10,24);return}
 const m=Math.max(1,...rows.map(r=>r[1])),p=40,bw=(w-p-8)/rows.length;x.fillStyle=mut;x.font='13px sans-serif';
 x.fillText(m,0,14);x.fillText('0',0,h-22);x.fillStyle=css('--acc');
 rows.forEach((r,i)=>{const bh=(h-40)*r[1]/m;x.fillRect(p+i*bw,h-24-bh,Math.max(1,bw-2),bh)});
 x.fillStyle=mut;x.fillText(rows[0][0],p,h-6);x.fillText(rows[rows.length-1][0],w-70,h-6)}
function donut(rows){const c=$('c2'),x=c.getContext('2d'),W=230,cx=115,R=100,r=58;x.clearRect(0,0,W,W);
 const tot=rows.reduce((a,b)=>a+b[1],0);let a0=-Math.PI/2;
 rows.forEach((row,i)=>{const a1=a0+2*Math.PI*row[1]/tot;x.beginPath();x.arc(cx,cx,R,a0,a1);x.arc(cx,cx,r,a1,a0,true);x.closePath();
  x.fillStyle=COL[i%COL.length];x.fill();x.strokeStyle=css('--panel');x.lineWidth=2;x.stroke();a0=a1});
 x.fillStyle=css('--ink');x.font='bold 22px sans-serif';x.textAlign='center';x.fillText(tot||0,cx,cx+4);
 x.font='12px sans-serif';x.fillStyle=css('--mut');x.fillText('events',cx,cx+22);x.textAlign='left';
 $('leg').innerHTML=rows.map((row,i)=>`<div><u style="background:${COL[i%COL.length]}"></u>${row[0].replace('cowrie.','')} <b>${row[1]}</b></div>`).join('')}
async function tick(){try{const s=await (await fetch('/api/stats?minutes='+$('win').value)).json();
 if(s.error){$('msg').textContent='Elasticsearch not ready: '+s.error;return}$('msg').textContent='';
 $('k1').textContent=s.events;$('k2').textContent=s.sessions;bars($('b2'),s.cmds);bars($('b3'),s.pws);line(s.time);donut(s.types)}catch(e){$('msg').textContent=e}
 const a=await (await fetch('/api/attack')).json();$('go').disabled=a.running;
 $('k3').textContent=a.running||a.done?(a.done+' / '+a.total):'idle';if(a.log.length){const L=$('log'),b=L.scrollTop+L.clientHeight>=L.scrollHeight-30;L.textContent=a.log.join('\n');if(b)L.scrollTop=L.scrollHeight}}
async function launch(){const r=await (await fetch('/api/launch?n='+$('n').value,{method:'POST'})).json();
 $('msg').textContent=r.started?'Attack started...':'Already running';tick()}
const FLD=[["n_login_attempts","Password attempts"],["login_success","Logged in? (1=yes, 0=no)"],["n_commands","Commands typed"],["n_unique_commands","Different commands"],["has_recon","Recon cmds (whoami, uname...) 1/0"],["has_download_cmd","wget / curl used 1/0"],["has_persistence","Persistence (cron, ssh keys) 1/0"],["has_exec","Ran a file (./x.sh) 1/0"],["has_miner","Crypto-miner 1/0"],["n_file_downloads","Files downloaded"],["n_file_uploads","Files uploaded"],["n_tunnel_requests","SSH tunnel requests"]];
const EX={"Only scanned":{},"Password guessing":{n_login_attempts:30},"Logged in, did nothing":{n_login_attempts:1,login_success:1},"Looked around":{n_login_attempts:2,login_success:1,n_commands:4,n_unique_commands:4,has_recon:1},"Downloaded malware":{n_login_attempts:2,login_success:1,n_commands:3,n_unique_commands:3,has_download_cmd:1,has_exec:1,n_file_downloads:1},"Used as proxy":{n_login_attempts:1,login_success:1,n_tunnel_requests:5}};
$('fm').innerHTML=FLD.map(f=>`<label style="font-size:13px;color:var(--mut)">${f[1]}<br><input id=f_${f[0]} type=number min=0 value=0 style="width:100%"></label>`).join('');
$('ex').innerHTML='Examples: '+Object.keys(EX).map(k=>`<button onclick="setEx('${k}')" style="margin:3px;padding:6px 12px;border-radius:16px;border:1px solid var(--line);background:var(--bg);color:var(--ink);cursor:pointer">${k}</button>`).join('');
function setEx(k){FLD.forEach(f=>$('f_'+f[0]).value=EX[k][f[0]]||0);predictNow()}
async function predictNow(){const d={};FLD.forEach(f=>d[f[0]]=$('f_'+f[0]).value);
 try{const r=await (await fetch('/api/predict',{method:'POST',body:JSON.stringify(d)})).json();
 if(r.error){$('res').innerHTML='<div class=note style="color:#f59e0b">'+r.error+'</div>';return}
 $('res').innerHTML=`<div style="font-size:15px;color:var(--mut)">Predicted attack type</div><div class=kpi style="font-size:38px">${r.label}</div><div class=note>confidence ${r.conf}%</div>`+r.probs.map(p=>`<div class=bar><span class=n>${p[0]}</span><i style="width:${Math.max(2,p[1]*2.4)}px"></i><b>${p[1]}%</b></div>`).join('')}catch(e){$('res').innerHTML='<div class=note>Error: '+e+'</div>'}}
tick();setInterval(tick,3000);
</script>
"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, body, ctype="application/json", code=200):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/": return self.send(PAGE, "text/html; charset=utf-8")
        if self.path.startswith("/api/stats"):
            try: m = int(self.path.split("minutes=")[1])
            except Exception: m = 30
            try: return self.send(json.dumps(es_stats(m)))
            except Exception as e: return self.send(json.dumps({"error": str(e)}))
        if self.path.split("?")[0] == "/me":
            for name, ct in (("me.jpg", "image/jpeg"), ("me.jpeg", "image/jpeg"), ("me.png", "image/png")):
                p = os.path.join(HERE, name)
                if os.path.exists(p):
                    with open(p, "rb") as f:
                        return self.send(f.read(), ct)
            return self.send("no photo", "text/plain", 404)
        if self.path == "/api/attack": return self.send(json.dumps(state))
        self.send("not found", "text/plain", 404)
    def do_POST(self):
        if self.path.startswith("/api/launch"):
            try: n = max(10, min(300, int(self.path.split("n=")[1])))
            except Exception: n = 60
            return self.send(json.dumps({"started": run_attack(n)}))
        if self.path == "/api/predict":
            try:
                n = int(self.headers.get("Content-Length", 0))
                return self.send(json.dumps(predict(json.loads(self.rfile.read(n) or b"{}"))))
            except Exception as e:
                return self.send(json.dumps({"error": str(e)}))
        self.send("not found", "text/plain", 404)

if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)   # localhost only
    print(f"Live demo: http://localhost:{PORT}   (Ctrl+C to stop)")
    try: webbrowser.open(f"http://localhost:{PORT}")
    except Exception: pass
    srv.serve_forever()
