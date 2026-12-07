/* ===== Browser-only engine: same detection rules as demo_site.py, same attack library as attacker_console.py ===== */
const SQLI=/('|")\s*(or|and)\s|union\s+select|--\s|;--|sleep\(|information_schema|drop\s+table|or\s+1\s*=\s*1/i;
const XSS=/<\s*script|on(error|load|focus|click|mouseover)\s*=|javascript:/i;
const TRAV=/\.\.\/|\.\.\\|\.\.%2f|\/etc\/(passwd|shadow|hosts)|boot\.ini|win\.ini/i;
const SENS_RE=/(\.env|\.git|\.svn|\.ht(access|passwd)|wp-login|wp-admin|wp-config|xmlrpc|phpmyadmin|adminer|backup|\.sql|dump|config\.(php|json|yml|bak)|web\.config|server-(status|info)|\.aws|\.ssh|id_rsa|actuator|phpinfo|shell\.php|c99|cgi-bin|\.bak|\.old|^\/console|^\/debug|\/admin\.php|^\/admin\/)/i;
const SENSITIVE=["/.env","/.git","/wp-login.php","/wp-admin","/phpmyadmin","/backup","/config","/server-status","/admin.php","/xmlrpc.php","/.aws","/id_rsa","/db.sql","/console"];
const PANEL=new Set(["/admin/panel","/admin/users","/admin/orders","/admin/settings","/admin/export","/admin/upload","/admin/logout"]);
const SEV={sql_injection:"High",path_traversal:"High",xss:"Medium",login_bruteforce:"Medium",recon_scan:"Low",post_login_activity:"High",honeytoken_access:"Critical"};
const ORDER=["Critical","High","Medium","Low"];
const STD={sql_injection:["A03:2021 Injection","T1190 Exploit Public-Facing Application"],xss:["A03:2021 Injection","T1190 Exploit Public-Facing Application (closest match)"],
 path_traversal:["A01:2021 Broken Access Control","T1190 Exploit Public-Facing Application"],login_bruteforce:["A07:2021 Identification and Authentication Failures","T1110 Brute Force"],
 recon_scan:["A05:2021 Security Misconfiguration (probed)","T1595 Active Scanning"],post_login_activity:["A07:2021 Identification and Authentication Failures","T1078 Valid Accounts"],
 honeytoken_access:["A05:2021 Security Misconfiguration (decoy secret exposed)","T1552.001 Unsecured Credentials: Credentials In Files"]};
/* HONEYTOKENS: bait no real visitor opens (all "secrets" are fake); advertised only in robots.txt */
const HONEY=new Set(["/internal/credentials.txt","/backup/customers_full.sql","/api/keys.json","/staff/passwords.txt"]);
const HONEY_USER="backup_admin";
const HONEY_FILES={"/internal/credentials.txt":"# internal use only (DECOY FILE - all values are fake)\nadmin_panel: backup_admin / Backup#2024\nsmtp: mailer@acme.invalid / FAKE-DECOY-0000\n",
 "/backup/customers_full.sql":"-- DECOY dump, fake data only\nINSERT INTO customers VALUES (1,'jdoe','jdoe@acme.invalid');\n",
 "/api/keys.json":'{"note": "DECOY file", "api_key": "FAKE-DECOY-KEY-0000", "secret": "FAKE-DECOY-SECRET-0000"}\n',
 "/staff/passwords.txt":"DECOY file - fake passwords\njdoe: Welcome1\nasmith: Summer2024\n"};
const RECS={login_bruteforce:"Add login rate limiting or lockout and require strong, unique admin passwords (ideally multi-factor).",
 sql_injection:"Use parameterised queries, validate input, and put a web application firewall rule in front of the search and product pages.",
 xss:"Encode all output, add a Content-Security-Policy header, and reject script tags in user input.",
 path_traversal:"Never build file paths from user input; use an allow-list of file names and block '..' sequences.",
 recon_scan:"Remove or lock hidden files and backups (.env, .git, *.sql) and restrict /admin to trusted IP addresses.",
 post_login_activity:"End the attacker's session, review every action and upload in the admin panel, and reset all admin credentials.",
 honeytoken_access:"Treat as a real intrusion attempt: find out how the bait was discovered and rotate any real secret with a similar name."};
/* simulated auto-block (same rule as the local dashboard): OFF by default; a blocked address gets HTTP 403 and its requests are no longer logged as attacks */
const DEF={autoblock:false,threshold:70,blocked:new Map(),ignore:new Map(),n:0};
const LEVELS=[[70,"Critical"],[40,"High"],[20,"Medium"],[0,"Low"]];
const PRODUCTS={1:["Laptop Pro 14","$899"],2:["Wireless Mouse","$19"],3:["USB-C Dock","$59"],4:["Mechanical Keyboard","$79"],5:["27-inch Monitor","$229"],6:["Webcam HD","$39"]};
const USERS_T=[["1","admin","admin@acme.invalid","Administrator"],["2","jdoe","jdoe@acme.invalid","Customer"],["3","asmith","asmith@acme.invalid","Customer"],["4","support","support@acme.invalid","Staff"],["5","guest","guest@acme.invalid","Customer"]];
const ORDERS_T=[["1001","jdoe","Laptop Pro 14","$899","Shipped"],["1002","asmith","Wireless Mouse","$19","Paid"],["1003","guest","USB-C Dock","$59","Pending"],["1004","jdoe","Monitor 27in","$249","Delivered"]];

function unquotePlus(s){s=s.replace(/\+/g," ");return s.replace(/%([0-9a-fA-F]{2})/g,(m,h)=>String.fromCharCode(parseInt(h,16)))}
function isHoney(method,path,body){
  const p=unquotePlus(path).toLowerCase().replace(/\/+$/,"");
  if(HONEY.has(p))return true;
  if(method==="POST"&&(p==="/login"||p==="/admin/login"))return(qs(body).username||[""])[0].trim().toLowerCase()===HONEY_USER;
  return false;
}
function classify(method,path,query,body,authed){
  if(isHoney(method,path,body))return"honeytoken_access";
  const text=unquotePlus(path+"?"+query+" "+body);
  if(SQLI.test(text))return"sql_injection";
  if(XSS.test(text))return"xss";
  if(TRAV.test(text))return"path_traversal";
  if(method==="POST"&&(path==="/login"||path==="/admin/login"))return"login_bruteforce";
  if(authed&&PANEL.has(path))return"post_login_activity";
  if(SENS_RE.test(path)||SENSITIVE.some(p=>path.toLowerCase().startsWith(p)))return"recon_scan";
  return"normal";
}
function qs(s){const o={};for(const[k,v]of new URLSearchParams(s))(o[k]=o[k]||[]).push(v);return o}
const first=(o,k)=>(o[k]&&o[k][0])||"";

/* ---- fake website: returns {code, page:{title,blocks}, token?} ; page blocks are rendered with textContent only ---- */
const SESS=new Set();
function rnd16(){let s="";for(let i=0;i<16;i++)s+="0123456789abcdef"[Math.floor(Math.random()*16)];return s}
const P=(title,blocks)=>({title,blocks});
function panelPage(title,blocks){return P("Admin: "+title,[{t:"admin-nav"},{t:"h",x:title},...blocks])}
function site(method,rawPath,body,token){
  const qi=rawPath.indexOf("?");const path=qi<0?rawPath:rawPath.slice(0,qi),query=qi<0?"":rawPath.slice(qi+1);const q=qs(query);
  if(method==="POST"&&(path==="/login"||path==="/admin/login")){
    const f=qs(body);
    if(first(f,"username")==="admin"&&first(f,"password")==="admin123"){const tok=rnd16();SESS.add(tok);
      return{code:200,token:tok,page:P("Admin panel",[{t:"h",x:"Login successful"},{t:"p",x:"Welcome, admin. (Decoy panel: nothing real here.)"},{t:"links",l:[["Open the admin panel","/admin/panel"]]}])}}
    return{code:401,page:P("Admin login",[{t:"h",x:"Admin login"},{t:"err",x:"Invalid username or password."},{t:"links",l:[["Try again","/admin"]]}])}
  }
  if(PANEL.has(path)){
    if(!SESS.has(token))return{code:302,page:P("Redirect",[{t:"p",x:"Redirecting to /admin ..."}]),redirect:"/admin"};
    if(path==="/admin/panel")return{code:200,page:panelPage("Dashboard",[{t:"p",x:"Orders today: 12   New users: 3   Revenue: $1,426"},{t:"p",x:"All data on this panel is fake."}])};
    if(path==="/admin/users")return{code:200,page:panelPage("Users",[{t:"table",h:["ID","Username","Email","Role"],r:USERS_T}])};
    if(path==="/admin/orders")return{code:200,page:panelPage("Orders",[{t:"table",h:["Order","User","Item","Total","Status"],r:ORDERS_T}])};
    if(path==="/admin/settings")return{code:200,page:panelPage("Settings",[{t:"p",x:"Site name: Acme Shop. Admin email: admin@acme.invalid. Maintenance mode: off."},{t:"p",x:"Read-only in this demo."}])};
    if(path==="/admin/export")return{code:200,page:panelPage("Export customers",[{t:"p",x:"customers.csv (fake data):"},{t:"pre",x:"id,username,email\n"+USERS_T.map(u=>u.slice(0,3).join(",")).join("\n")}])};
    if(path==="/admin/upload"){
      if(method==="POST"){const n=(first(qs(body),"filename")||"file").slice(0,60);return{code:200,page:panelPage("Upload",[{t:"p",x:"File "+n+" received. (Nothing is saved: this is a decoy.)"}])}}
      return{code:200,page:panelPage("Upload",[{t:"form",id:"upload",action:"/admin/upload",method:"POST",f:["filename"],b:"Upload"}])}}
    if(path==="/admin/logout"){SESS.delete(token);return{code:200,page:P("Logged out",[{t:"h",x:"You have been logged out"},{t:"links",l:[["Home","/"]]}])}}
  }
  if(path==="/")return{code:200,page:P("Home",[{t:"h",x:"Welcome to Acme Shop"},{t:"p",x:"Quality electronics at fair prices."},{t:"form",id:"search",action:"/search",method:"GET",f:["q"],b:"Search"},{t:"cards",l:Object.entries(PRODUCTS).map(([i,v])=>[v[0],v[1],"/products?id="+i])}])};
  if(path==="/products"){const id=parseInt(first(q,"id")||"1",10);const p=PRODUCTS[id];
    if(!p)return{code:404,page:P("Not found",[{t:"h",x:"Product not found"}])};
    return{code:200,page:P(p[0],[{t:"h",x:p[0]},{t:"p",x:"Price: "+p[1]},{t:"p",x:"In stock. Ships in 2 days."}])}}
  if(path==="/search")return{code:200,page:P("Search",[{t:"h",x:"Search results"},{t:"p",x:"No products found for: "+first(q,"q").slice(0,80)}])};
  if(path==="/about")return{code:200,page:P("About",[{t:"h",x:"About Acme"},{t:"p",x:"A fictional company used to demonstrate honeypot-based attack detection."}])};
  if(path==="/contact")return{code:200,page:P("Contact",[{t:"h",x:"Contact"},{t:"p",x:"support@acme.invalid"}])};
  if(path==="/robots.txt")return{code:200,page:P("robots.txt",[{t:"pre",x:"User-agent: *\nDisallow: /internal/\nDisallow: /backup/\nDisallow: /api/keys.json\nDisallow: /staff/\n"}])};
  const hp=unquotePlus(path).toLowerCase().replace(/\/+$/,"");
  if(HONEY_FILES[hp])return{code:200,page:P("File",[{t:"pre",x:HONEY_FILES[hp]}])};
  if(path==="/admin"||path==="/login")return{code:200,page:P("Admin login",[{t:"h",x:"Admin login"},{t:"form",id:"login",action:"/login",method:"POST",f:["username","password"],b:"Sign in"}])};
  return{code:404,page:P("Not found",[{t:"h",x:"404 - Page not found"}])};
}

/* ---- event log (replaces web_events.jsonl) + request pipeline ---- */
const EVENTS=[];
const pad=n=>String(n).padStart(2,"0");
function autoblockCheck(){
  if(!DEF.autoblock)return;const now=Date.now()/1000;
  const ev=EVENTS.filter(e=>now-e.ts<=300&&e.ts>(DEF.ignore.get(e.src_ip)||0));
  for(const p of buildProfiles(ev))if(p.score>=DEF.threshold&&!DEF.blocked.has(p.ip)){const d=new Date();DEF.blocked.set(p.ip,{since:pad(d.getHours())+":"+pad(d.getMinutes())+":"+pad(d.getSeconds()),score:p.score,hits:0})}
}
function defenseLocal(){autoblockCheck();return{telegram:{browser:true},autoblock:{enabled:DEF.autoblock,threshold:DEF.threshold,blocked:[...DEF.blocked].map(([ip,v])=>({ip,since:v.since,score:v.score,hits:v.hits}))}}}
function defensePostLocal(u){
  if(u.startsWith("/api/autoblock")){DEF.autoblock=/on=1/.test(u);autoblockCheck();return{ok:true}}
  if(u.startsWith("/api/unblock")){const ip=decodeURIComponent(u.split("ip=")[1]||"");DEF.blocked.delete(ip);DEF.ignore.set(ip,Date.now()/1000);return{ok:true}}
  return{ok:false,msg:"Telegram is not available in the browser version"};
}
function request(method,rawPath,body,ua,token){
  body=body||"";
  if(DEF.blocked.has("127.0.0.1")){DEF.blocked.get("127.0.0.1").hits++;return{code:403,page:P("Blocked",[{t:"h",x:"403 Forbidden"},{t:"p",x:"Your address was blocked by the honeypot auto-response (simulated)."}])}}
  if(++DEF.n%10===0)autoblockCheck();
  const qi=rawPath.indexOf("?");const path=qi<0?rawPath:rawPath.slice(0,qi);let query=qi<0?"":rawPath.slice(qi+1);
  const authed=SESS.has(token)&&PANEL.has(path);
  const res=site(method,rawPath,body,token);
  const form=qs(body);
  if(method==="POST"&&path==="/admin/upload")query="file="+first(form,"filename").slice(0,60);
  const d=new Date();
  EVENTS.push({ts:d.getTime()/1000,t:pad(d.getHours())+":"+pad(d.getMinutes())+":"+pad(d.getSeconds()),src_ip:"127.0.0.1",method,path:path.slice(0,120),query:query.slice(0,200),user_agent:ua,
    username:first(form,"username").slice(0,60),password:first(form,"password").slice(0,60),attack_type:classify(method,path,query,body,authed),status:res.code});
  if(EVENTS.length>5000)EVENTS.splice(0,EVENTS.length-5000);
  return res;
}

/* ---- dashboard analytics (port of analyze() in web_dashboard.py) ---- */
function topN(arr,n){const m=new Map();for(const k of arr)m.set(k,(m.get(k)||0)+1);return[...m.entries()].filter(e=>e[0]).sort((a,b)=>b[1]-a[1]).slice(0,n||8).map(e=>[e[0],e[1]])}
function dec(s){try{return decodeURIComponent(s)}catch(e){return s}}
function warningsLocal(all,now){
  const by=new Map();for(const x of all)if(now-x.ts<=60){if(!by.has(x.src_ip))by.set(x.src_ip,[]);by.get(x.src_ip).push(x)}
  const out=[];
  for(const[ip,es]of by){
    const logins=es.filter(x=>x.attack_type==="login_bruteforce");
    const ht=es.filter(x=>x.attack_type==="honeytoken_access");
    if(ht.length)out.push(["Critical","DECOY BAIT touched by "+ip+": "+ht.length+" access(es), e.g. "+dec(ht[ht.length-1].path)+". No real visitor opens these, so treat it as an intrusion attempt."]);
    if(logins.some(x=>x.status===200))out.push(["Critical","A login SUCCEEDED with a guessed password from "+ip+". Treat the admin account as compromised."]);
    const pl=es.filter(x=>x.attack_type==="post_login_activity");
    if(pl.length){const up=pl.filter(x=>x.method==="POST"&&x.path==="/admin/upload").length;out.push(["Critical","Attacker activity INSIDE the admin panel from "+ip+": "+pl.length+" actions"+(up?", "+up+" file upload attempts.":".")])}
    if(logins.length>=10)out.push(["High","Possible brute-force attack from "+ip+": "+logins.length+" login attempts in the last minute."]);
    const inj=es.filter(x=>["sql_injection","xss","path_traversal"].includes(x.attack_type));
    if(inj.length>=5)out.push(["High","Active exploitation attempts from "+ip+": "+inj.length+" injection or traversal requests in the last minute."]);
    const sc=es.filter(x=>x.attack_type==="recon_scan");
    if(sc.length>=20)out.push(["Medium","Reconnaissance scan from "+ip+": "+sc.length+" probes in the last minute."]);
  }
  const rank={Critical:0,High:1,Medium:2};out.sort((a,b)=>rank[a[0]]-rank[b[0]]);
  return out.slice(0,3).map(x=>({level:x[0],msg:x[1]}));
}
function buildProfiles(ev){
  const by=new Map();for(const e of ev)if(e.attack_type!=="normal"){if(!by.has(e.src_ip))by.set(e.src_ip,[]);by.get(e.src_ip).push(e)}
  const out=[];
  for(const[ip,es]of by){
    const c={};for(const t of Object.keys(SEV))c[t]=0;es.forEach(e=>c[e.attack_type]++);
    const guessed=es.filter(e=>e.attack_type==="login_bruteforce"&&e.status===200).length;
    const uploads=es.filter(e=>e.attack_type==="post_login_activity"&&e.method==="POST"&&e.path==="/admin/upload").length;
    const inj=c.sql_injection+c.xss+c.path_traversal;
    let score=Math.min(c.login_bruteforce,20)+(guessed?30:0)+Math.min(inj,10)*3+Math.min(c.recon_scan,30)*0.5+(c.post_login_activity?20:0)+(uploads?10:0)+(c.honeytoken_access?40:0);
    score=Math.min(100,Math.round(score));const level=LEVELS.find(l=>score>=l[0])[1];
    const txt=[es.length+" suspicious requests from "+ip+" between "+es[0].t+" and "+es[es.length-1].t+"."];
    if(c.login_bruteforce)txt.push("Tried "+c.login_bruteforce+" logins on the admin form"+(guessed?" and a GUESSED PASSWORD WORKED, so the admin account is taken.":"; none worked."));
    if(inj)txt.push("Sent "+inj+" injection or traversal requests ("+c.sql_injection+" SQL injection, "+c.xss+" XSS, "+c.path_traversal+" path traversal).");
    if(c.recon_scan)txt.push("Probed "+c.recon_scan+" sensitive paths (hidden files, backups, admin tools).");
    if(c.post_login_activity)txt.push("Used the admin panel after logging in ("+c.post_login_activity+" actions"+(uploads?", "+uploads+" file upload attempts).":")."));
    if(c.honeytoken_access)txt.push("Touched "+c.honeytoken_access+" decoy bait item(s) holding fake secrets, which no real visitor ever opens.");
    const types=Object.keys(SEV).filter(t=>c[t]);const cnt={};types.forEach(t=>cnt[t]=c[t]);
    out.push({ip,score,level,requests:es.length,summary:txt.join(" "),mitre:[...new Set(types.map(t=>STD[t][1]))].sort(),owasp:[...new Set(types.map(t=>STD[t][0]))].sort(),actions:types.map(t=>RECS[t]),counts:cnt});
  }
  out.sort((a,b)=>b.score-a.score);return out;
}
function analyzeLocal(w){
  const now=Date.now()/1000;let ev=EVENTS;if(w)ev=ev.filter(e=>now-e.ts<=w*60);
  const atk=ev.filter(e=>e.attack_type!=="normal");
  const tl=Array.from({length:30},()=>[0,0]);
  for(const e of ev){const i=29-Math.floor((now-e.ts)/10);if(i>=0&&i<30)tl[i][e.attack_type!=="normal"?0:1]++}
  const alerts=[];
  for(const t of Object.keys(SEV)){const es=atk.filter(e=>e.attack_type===t);
    if(es.length){const l=es[es.length-1];const ex=dec(l.path+(l.query?"?"+l.query:""));alerts.push({sev:SEV[t],type:t,count:es.length,last:l.t,example:ex.slice(0,90),owasp:STD[t][0],mitre:STD[t][1]})}}
  alerts.sort((a,b)=>ORDER.indexOf(a.sev)-ORDER.indexOf(b.sev)||b.count-a.count);
  const risk=ORDER.find(l=>alerts.some(a=>a.sev===l))||"None";
  return{total:ev.length,attacks:atk.length,rate:atk.filter(e=>now-e.ts<=60).length,ips:new Set(atk.map(e=>e.src_ip)).size,risk,
    succeeded:atk.filter(e=>e.attack_type==="login_bruteforce"&&e.status===200).length,postlogin:atk.filter(e=>e.attack_type==="post_login_activity").length,honey:atk.filter(e=>e.attack_type==="honeytoken_access").length,profiles:buildProfiles(ev).slice(0,5),
    types:topN(ev.map(e=>e.attack_type)),paths:topN(atk.map(e=>dec(e.path))),creds:topN(atk.filter(e=>e.attack_type==="login_bruteforce").map(e=>e.username+" / "+e.password)),
    agents:topN(atk.map(e=>e.user_agent||"(none)")),timeline:tl,alerts,warnings:warningsLocal(EVENTS,now),
    recent:ev.slice(-16).reverse().map(e=>[e.t,e.method,dec(e.path+(e.query?"?"+e.query:"")),e.attack_type,SEV[e.attack_type]||"-",e.status])};
}

/* ---- report export (client-side download) ---- */
function csvSafe(v){v=v==null?"":String(v);return /^[=+\-@\t\r]/.test(v)?"'"+v:v}
function csvCell(v){v=csvSafe(v);return /[",\n\r]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v}
function isoLocal(ts){const d=new Date(ts*1000);return d.getFullYear()+"-"+pad(d.getMonth()+1)+"-"+pad(d.getDate())+"T"+pad(d.getHours())+":"+pad(d.getMinutes())+":"+pad(d.getSeconds())}
function exportRows(w){const now=Date.now()/1000;let ev=EVENTS;if(w)ev=ev.filter(e=>now-e.ts<=w*60);
  return ev.map(e=>{const s=STD[e.attack_type]||["",""];return{time:isoLocal(e.ts),src_ip:e.src_ip,method:e.method,path:dec(e.path),query:dec(e.query),user_agent:e.user_agent,status:e.status,detected_as:e.attack_type,severity:SEV[e.attack_type]||"-",owasp_2021:s[0],mitre_attack:s[1]}})}
function buildReport(fmt,w){
  const rows=exportRows(w);const stamp=new Date().toISOString().replace(/[-:]/g,"").slice(0,15).replace("T","_");
  if(fmt==="json"){const s=analyzeLocal(w);
    const rep={generated_at:isoLocal(Date.now()/1000),window_minutes:w,summary:{requests:s.total,attacks:s.attacks,threat_level:s.risk,logins_succeeded:s.succeeded,actions_after_login:s.postlogin,decoy_bait_touched:s.honey,
      by_type:s.alerts.map(a=>({type:a.type,count:a.count,severity:a.sev,owasp_2021:a.owasp,mitre_attack:a.mitre})),top_paths:s.paths,top_credentials:s.creds,early_warnings:s.warnings,attacker_profiles:s.profiles},events:rows};
    return{name:"honeypot_report_"+stamp+".json",mime:"application/json",text:JSON.stringify(rep,null,1)}}
  const cols=["time","src_ip","method","path","query","user_agent","status","detected_as","severity","owasp_2021","mitre_attack"];
  return{name:"honeypot_events_"+stamp+".csv",mime:"text/csv;charset=utf-8",text:"\ufeff"+[cols.join(",")].concat(rows.map(r=>cols.map(c=>csvCell(r[c])).join(","))).join("\r\n")}
}
function exportReportLocal(fmt,w){const r=buildReport(fmt,w);const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([r.text],{type:r.mime}));a.download=r.name;document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},500)}

/* ---- attack library (port of attacker_console.py: 579 distinct requests) ---- */
const RECON_FILES=[".env",".env.bak",".git/config",".git/HEAD",".svn/entries",".htaccess",".htpasswd","wp-config.php.bak","config.php","config.json","config.yml","web.config","backup.zip","backup.sql","db.sql","dump.sql","database.sql.gz",".aws/credentials",".ssh/id_rsa","id_rsa","phpinfo.php","adminer.php","shell.php","server-status","actuator/env"];
const RECON_DIRS=["/","/old/","/backup/","/admin/"];
const RECON_EXTRA=["/wp-login.php","/wp-admin/","/xmlrpc.php","/phpmyadmin/","/cgi-bin/test.cgi","/console","/debug"];
const A_USERS=["admin","root","administrator","test","user","guest","manager","support","operator","webmaster","demo","info","sysadmin","backup","oracle"];
const A_PASS=["admin","123456","password","admin123","letmein","qwerty","root","toor","12345678","welcome","123456789","111111","abc123","password1","changeme","iloveyou","000000","Passw0rd","secret","admin@123"];
const SQLI_PAY=["1' OR '1'='1","1' OR 1=1 --","1 UNION SELECT username,password FROM users--","' UNION SELECT NULL,NULL--","admin'--","1; DROP TABLE users;--","1' AND SLEEP(5)--","1' AND 1=1 --","' OR 'a'='a","1 AND (SELECT COUNT(*) FROM information_schema.tables)>0","1' UNION SELECT table_name FROM information_schema.tables--","x' OR 1=1;--"];
const SQLI_AT=["/products?id=","/search?q=","/item?id=","/category?name=","/user?id=","/order?ref="];
const XSS_PAY=["<script>alert(1)</script>","<img src=x onerror=alert(1)>","<svg onload=alert(1)>","javascript:alert(document.cookie)","<body onload=alert(1)>","\"><script>alert(document.domain)</script>","<iframe src=javascript:alert(1)>","<input onfocus=alert(1) autofocus>","<a onclick=alert(1)>x</a>","<div onmouseover=alert(1)>x</div>"];
const XSS_AT=["/search?q=","/comment?text=","/contact?name=","/products?review=","/feedback?msg="];
const TRAV_PAY=["../../etc/passwd","../../../etc/passwd","....//....//etc/passwd","..%2f..%2fetc%2fpasswd","%2e%2e/%2e%2e/etc/passwd","../../boot.ini","../../etc/shadow","..\\..\\windows\\win.ini","../../../../etc/hosts","../../../../windows/win.ini"];
const TRAV_AT=["/download?file=","/static/","/view?page=","/include?path=","/image?name="];
const LIB={scan:[],brute:[],sqli:[],xss:[],trav:[],honey:[]};
for(const d of RECON_DIRS)for(const f of RECON_FILES)LIB.scan.push(["GET",d+f,null]);
for(const p of RECON_EXTRA)LIB.scan.push(["GET",p,null]);
for(const u of A_USERS)for(const p of A_PASS)LIB.brute.push(["POST","/login","username="+encodeURIComponent(u)+"&password="+encodeURIComponent(p)]);
for(const a of SQLI_AT)for(const p of SQLI_PAY)LIB.sqli.push(["GET",a+p,null]);
for(const a of XSS_AT)for(const p of XSS_PAY)LIB.xss.push(["GET",a+p,null]);
for(const a of TRAV_AT)for(const p of TRAV_PAY)LIB.trav.push(["GET",a+p,null]);
["/robots.txt","/internal/credentials.txt","/backup/customers_full.sql","/api/keys.json","/staff/passwords.txt"].forEach(p=>LIB.honey.push(["GET",p,null]));
LIB.honey.push(["POST","/login","username=backup_admin&password=Backup%232024"]);      // reuse of the credential found in the bait file
const LIB_TOTAL=Object.values(LIB).reduce((s,v)=>s+v.length,0);
const NORMAL=["/","/about","/contact","/products?id=1","/products?id=2","/products?id=3","/admin"].map(p=>["GET",p,null]);
const ATTACKER_UA="ThesisLabAttackConsole/1.0";
const POSTLOGIN=[["GET","/admin/panel",null],["GET","/admin/users",null],["GET","/admin/orders",null],["GET","/admin/settings",null],["GET","/admin/export",null],["GET","/admin/upload",null],["POST","/admin/upload","filename=c99_shell.php"],["POST","/admin/upload","filename=backdoor.php"],["GET","/admin/logout",null]];
function shuffle(a){for(let i=a.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[a[i],a[j]]=[a[j],a[i]]}return a}
function plan(kind,n){
  if(kind==="sweep")return shuffle(Object.entries(LIB).flatMap(([k,v])=>v.map(x=>[k,...x])));
  const items=[];const mix=["scan","scan","scan","brute","brute","brute","sqli","sqli","xss","trav","normal"];
  for(let i=0;i<n;i++){const k=kind==="mixed"?mix[Math.floor(Math.random()*mix.length)]:kind;const src=k==="normal"?NORMAL:LIB[k];const x=src[Math.floor(Math.random()*src.length)];items.push([k,...x])}
  return items;
}
if(typeof module!=="undefined")module.exports={DEF,defenseLocal,defensePostLocal,autoblockCheck,buildProfiles,classify,request,analyzeLocal,buildReport,warningsLocal,STD,LIB,LIB_TOTAL,plan,EVENTS,SESS,POSTLOGIN,ATTACKER_UA,site};
