import sys, re
sys.path.insert(0, "/mnt/user-data/outputs/web3")
from web_dashboard import PAGE
page = PAGE
def sub(s, old, new):
    assert s.count(old) == 1, old[:70]; return s.replace(old, new)
page = sub(page, "<title>Honeypot Web Dashboard</title>", "<title>Honeypot Web Attack Demo (browser version)</title>")
page = sub(page, "live view of attacks on the demo website (localhost lab)", "live view of attacks on the demo website (browser version)")
page = re.sub(r'<div class=me id=meb.*?</div></header>', '</header>', page, flags=re.S)
page = sub(page, "const s=await (await fetch('/api/data?w='+$('w').value)).json();", "const s=analyzeLocal(+$('w').value);")
css = """.site{background:#f5f7fb;color:#1f2937;border-radius:8px;overflow:hidden;min-height:300px}
.snav{background:#1e3a8a;color:#fff;padding:10px 16px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}.snav b{margin-right:auto;font-size:18px}.snav a{color:#dbeafe;text-decoration:none;cursor:pointer}
.smain{padding:16px}.smain h3{margin:0 0 10px}.smain a{color:#1d4ed8;cursor:pointer}.smain input{padding:8px;border:1px solid #cbd5e1;border-radius:6px;margin:3px 0;width:200px}
.smain button{padding:8px 16px;background:#1e3a8a;color:#fff;border:0;border-radius:6px;cursor:pointer}.serr{color:#b91c1c}.anav{background:#e0e7ff;padding:8px;border-radius:6px}
.st{border-collapse:collapse;width:100%}.st td,.st th{border:1px solid #e2e8f0;padding:6px;text-align:left;max-width:none;white-space:normal;color:#1f2937}.st th{color:#1f2937}
.sgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:10px}.sp{background:#fff;border-radius:8px;padding:10px;box-shadow:0 1px 3px #0002}.smain pre{background:#e2e8f0;padding:8px;border-radius:6px;overflow:auto}
.ab{display:flex;gap:6px;align-items:center;margin-bottom:8px}.ab input{flex:1;padding:8px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink);font-size:15px}
.abtn{background:var(--hi);color:#fff;border:0;border-radius:8px;padding:9px 14px;font-size:15px;font-weight:600;cursor:pointer;margin:3px 4px 3px 0}.abtn.alt{background:#7c2d12}.abtn.gr{background:#334155}.abtn:disabled{background:#475569;cursor:default}
#alog{background:#0a0508;color:#fda4af;padding:10px;border-radius:8px;font-size:12px;height:150px;overflow:auto;white-space:pre-wrap;word-break:break-all;margin:8px 0 0;font-family:Consolas,monospace}
.kpi{font-size:30px;font-weight:700;color:var(--hi)}.wide{flex:1.4}
@media(max-width:700px){main{padding:14px}.sgrid{grid-template-columns:1fr 1fr}}
</style>"""
page = sub(page, "</style>", css)
panels = """<div class=card style="margin-bottom:16px"><h2>Live demo: a honeypot lab in your browser</h2>
<p class=note style="font-size:14px;margin:0">This page runs three cooperating parts entirely in your browser: <b>1)</b> a decoy website (Acme Shop), <b>2)</b> a separate attacker console that attacks it, and <b>3)</b> the honeypot dashboard below that detects and classifies every request. Try it: press <b>Full sweep</b> or <b>Post-login session</b>, or type your own attack in the website's address bar (for example <code>/search?q=' OR 1=1 --</code>). Nothing is sent over the network and no real system is attacked. Detection is rule-based (regular expressions), not machine learning. Early-warning banners (brute force, successful login, activity inside the admin panel) appear at the top, alerts are mapped to OWASP Top 10 and MITRE ATT&amp;CK, and the dashboard can download a CSV or JSON report. A planted weak login (<code>admin</code> / <code>admin123</code>) opens a fake admin panel. The full project (Cowrie SSH honeypot, ELK, ML evaluation on 222,767 real sessions) is on GitHub.</p></div>
<div class=row>
<div class="card wide"><h2>1. Demo website (target)</h2>
<div class=ab><input id=addr value="/" aria-label="address"><button class="abtn gr" id=go>Go</button><span class=note id=code></span></div>
<div class=site id=site></div></div>
<div class=card id=atkCard><h2>2. Attacker console (red team)</h2>
<span class=kpi id=lt>-</span> <span class=note>&nbsp;distinct attack requests in the library &nbsp;(<span id=lb></span>)</span>
<div style="margin:10px 0"><button class="abtn alt" data-run=sweep>Full sweep: send EVERY attack once</button><button class="abtn alt" data-run=postlogin>Post-login session</button><button class="abtn alt" data-run=honey>Honeytoken hunt</button></div>
<div style="margin:6px 0">Requests: <input id=n type=number value=30 min=1 max=5000 style="width:90px;padding:7px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--ink)"></div>
<div><button class=abtn data-run=scan>Path scan</button><button class=abtn data-run=brute>Login brute force</button><button class=abtn data-run=sqli>SQL injection</button><button class=abtn data-run=xss>XSS</button><button class=abtn data-run=trav>Path traversal</button><button class="abtn alt" data-run=mixed>Mixed</button></div>
<div style="margin-top:10px" class=note>Manual request (you are the attacker):</div>
<div class=ab><select id=mm><option>GET<option>POST</select><input id=mp value="/search?q=' OR 1=1 --" aria-label="path"><input id=mb placeholder="POST body e.g. username=admin&password=admin123" aria-label="body"><button class=abtn id=send>Send</button></div>
<div class=note id=mr></div>
<div style="margin-top:8px"><b>Progress:</b> <span id=prog>idle</span> &nbsp;<button class="abtn gr" id=rst>Reset all data</button></div>
<pre id=alog>(no attack yet)</pre></div></div>
"""
page = sub(page, "<div id=wn></div>\n", "<div id=wn></div>\n" + panels)
page = sub(page, "async function defGet(){return await (await fetch('/api/defense')).json()}", "async function defGet(){return defenseLocal()}")
page = sub(page, "async function defPost(u){return await (await fetch(u,{method:'POST',headers:{'X-Demo':'1'}})).json()}", "async function defPost(u){return defensePostLocal(u)}")
page = sub(page, "function exportReport(f){location.href='/api/export?fmt='+f+'&w='+$('w').value}", "function exportReport(f){exportReportLocal(f,+$('w').value)}")
engine = open("engine.js").read().split("if(typeof module")[0].replace("</script>", "<\\/script>")
page = sub(page, "<script>\nconst $=id=>", "<script>\n" + engine + "\n</script>\n<script>\n" + open("ui.js").read() + "\n</script>\n<script>\nconst $=id=>")
open("index.html", "w", encoding="utf-8").write(page)
print(len(page))
