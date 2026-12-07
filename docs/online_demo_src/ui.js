/* ===== UI glue for the website and attacker panels (all text set with textContent) ===== */
const $$=id=>document.getElementById(id);
let siteToken=null,atkToken=null,running=false;
function el(tag,cls,txt){const e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e}
function link(txt,href){const a=el("a",null,txt);a.href="#";a.onclick=ev=>{ev.preventDefault();visit("GET",href)};return a}
function renderPage(pg){
  const box=$$("site");box.textContent="";
  const nav=el("div","snav");nav.append(el("b",null,"Acme Shop"));[["Home","/"],["Products","/products?id=1"],["About","/about"],["Contact","/contact"],["Admin","/admin"]].forEach(l=>nav.append(link(l[0],l[1])));box.append(nav);
  const main=el("div","smain");box.append(main);
  for(const b of pg.blocks){
    if(b.t==="h")main.append(el("h3",null,b.x));
    else if(b.t==="p")main.append(el("p",null,b.x));
    else if(b.t==="err")main.append(el("p","serr",b.x));
    else if(b.t==="pre")main.append(el("pre",null,b.x));
    else if(b.t==="links"){const d=el("p");b.l.forEach(l=>{d.append(link(l[0],l[1]));d.append(" ")});main.append(d)}
    else if(b.t==="admin-nav"){const d=el("p","anav");d.append(el("b",null,"Admin panel (decoy)  "));[["Dashboard","/admin/panel"],["Users","/admin/users"],["Orders","/admin/orders"],["Settings","/admin/settings"],["Export","/admin/export"],["Upload","/admin/upload"],["Log out","/admin/logout"]].forEach(l=>{d.append(link(l[0],l[1]));d.append(" | ")});main.append(d)}
    else if(b.t==="table"){const t=el("table","st");const h=el("tr");b.h.forEach(x=>h.append(el("th",null,x)));t.append(h);b.r.forEach(r=>{const tr=el("tr");r.forEach(c=>tr.append(el("td",null,c)));t.append(tr)});main.append(t)}
    else if(b.t==="cards"){const g=el("div","sgrid");b.l.forEach(c=>{const d=el("div","sp");d.append(el("b",null,c[0]),el("br"),c[1],el("br"),link("View",c[2]));g.append(d)});main.append(g)}
    else if(b.t==="form"){
      const f=el("form");const inputs={};
      b.f.forEach(n=>{const i=el("input");i.name=n;i.placeholder=n;if(n==="password")i.type="password";inputs[n]=i;f.append(i," ")});
      const btn=el("button",null,b.b);btn.type="submit";f.append(btn);
      f.onsubmit=ev=>{ev.preventDefault();const u=new URLSearchParams();b.f.forEach(n=>u.set(n,inputs[n].value));
        if(b.method==="GET")visit("GET",b.action+"?"+u.toString());else visit("POST",b.action,u.toString())};
      main.append(f)}
  }
}
function visit(method,path,body){
  const res=request(method,path,body||"","Visitor browser (demo)",siteToken);
  if(res.token)siteToken=res.token;
  if(res.redirect)return visit("GET",res.redirect);
  $$("addr").value=path;$$("code").textContent="HTTP "+res.code;renderPage(res.page);refreshDash();
}
function refreshDash(){if(typeof tick==="function")tick()}
function setBusy(b){running=b;document.querySelectorAll("#atkCard button").forEach(x=>{if(x.id!=="rst")x.disabled=b})}
function atkLog(lines){$$("alog").textContent=lines.join("\n")}
function run(kind){
  if(running)return;setBusy(true);const log=[];
  if(kind==="postlogin"){
    const steps=[["POST","/login","username=admin&password=admin123"],...POSTLOGIN];let i=0;atkToken=null;
    const next=()=>{if(i>=steps.length){$$("prog").textContent="done: "+steps.length+" requests";setBusy(false);refreshDash();return}
      const[m,p,b]=steps[i++];const r=request(m,p,b||"",ATTACKER_UA,atkToken);if(r.token)atkToken=r.token;
      log.push("["+i+"/"+steps.length+"] "+m+" "+p+(b?"  ["+b+"]":"")+"  ->  "+r.code);atkLog(log.slice(-8));$$("prog").textContent=i+" / "+steps.length;refreshDash();setTimeout(next,350)};
    next();return}
  const n=Math.max(1,Math.min(5000,parseInt($$("n").value,10)||30));const items=plan(kind,n);let i=0;
  const timer=setInterval(()=>{
    for(let c=0;c<6&&i<items.length;c++,i++){const[k,m,p,b]=items[i];const r=request(m,p,b||"",ATTACKER_UA,null);if(i>=items.length-8)log.push("["+(i+1)+"/"+items.length+"] "+k+" "+m+" "+p+(b?"  ["+b+"]":"")+"  ->  "+r.code)}
    $$("prog").textContent=i+" / "+items.length;atkLog(log.slice(-8));
    if(i>=items.length){clearInterval(timer);setBusy(false);refreshDash()}else if(i%60===0)refreshDash()},25);
}
function manual(){
  const r=request($$("mm").value,$$("mp").value||"/",$$("mb").value,ATTACKER_UA,atkToken);if(r.token)atkToken=r.token;
  const t=r.page.blocks.map(b=>b.x||"").join(" ").slice(0,140);$$("mr").textContent="Response "+r.code+(r.redirect?" (redirect to "+r.redirect+")":"")+": "+t;refreshDash();
}
function resetAll(){EVENTS.length=0;SESS.clear();DEF.blocked.clear();DEF.ignore.clear();DEF.autoblock=false;siteToken=null;atkToken=null;$$("prog").textContent="idle";atkLog(["(no attack yet)"]);$$("mr").textContent="";refreshDash();visit("GET","/");EVENTS.length=0;refreshDash()}
window.addEventListener("DOMContentLoaded",()=>{
  $$("lt").textContent=LIB_TOTAL;$$("lb").textContent=Object.entries(LIB).map(e=>e[0]+": "+e[1].length).join(" | ");
  $$("go").onclick=()=>visit("GET",$$("addr").value||"/");$$("addr").onkeydown=e=>{if(e.key==="Enter")visit("GET",$$("addr").value||"/")};
  document.querySelectorAll("[data-run]").forEach(b=>b.onclick=()=>run(b.dataset.run));
  $$("send").onclick=manual;$$("rst").onclick=resetAll;
  visit("GET","/");EVENTS.length=0;refreshDash();
});
