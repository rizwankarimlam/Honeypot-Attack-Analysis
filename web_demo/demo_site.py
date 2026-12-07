"""demo_site.py - SEGMENT 1: the DEMO WEBSITE (the target of the attacks).
Run:  python demo_site.py      then open  http://localhost:8081
It listens on 127.0.0.1 ONLY (this PC). Every request is classified by simple rules and appended to
web_events.jsonl, which the honeypot dashboard (segment 3) reads. No pip packages needed."""
import json, os, re, time, threading, html, secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote_plus

PORT = int(os.environ.get("SITE_PORT", "8081"))
HERE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(HERE, "web_events.jsonl")
LOCK = threading.Lock()

SQLI = re.compile(r"('|\")\s*(or|and)\s|union\s+select|--\s|;--|sleep\(|information_schema|drop\s+table|or\s+1\s*=\s*1", re.I)
XSS = re.compile(r"<\s*script|on(error|load|focus|click|mouseover)\s*=|javascript:", re.I)
TRAV = re.compile(r"\.\./|\.\.\\|\.\.%2f|/etc/(passwd|shadow|hosts)|boot\.ini|win\.ini", re.I)
SENS_RE = re.compile(r"(\.env|\.git|\.svn|\.ht(access|passwd)|wp-login|wp-admin|wp-config|xmlrpc|phpmyadmin|adminer|backup|\.sql|dump|"
                     r"config\.(php|json|yml|bak)|web\.config|server-(status|info)|\.aws|\.ssh|id_rsa|actuator|phpinfo|shell\.php|c99|cgi-bin|"
                     r"\.bak|\.old|^/console|^/debug|/admin\.php|^/admin/)", re.I)
SENSITIVE = ("/.env", "/.git", "/wp-login.php", "/wp-admin", "/phpmyadmin", "/backup", "/config", "/server-status",
             "/admin.php", "/xmlrpc.php", "/.aws", "/id_rsa", "/db.sql", "/console")

# HONEYTOKENS: bait that no real visitor has any reason to open. Any touch is an instant, near-zero-false-positive alert.
# All "secrets" below are fake. The bait is advertised only in robots.txt (Disallow) and in an HTML comment.
HONEY = {"/internal/credentials.txt", "/backup/customers_full.sql", "/api/keys.json", "/staff/passwords.txt"}
HONEY_USER = "backup_admin"          # a username that exists only inside the fake credentials file

def is_honey(method, path, body):
    p = unquote_plus(path).lower().rstrip("/")
    if p in HONEY: return True
    if method == "POST" and p in ("/login", "/admin/login"):
        return (parse_qs(body).get("username") or [""])[0].strip().lower() == HONEY_USER      # a stolen decoy credential is being used
    return False

HONEY_FILES = {"/internal/credentials.txt": "# internal use only (DECOY FILE - all values are fake)\nadmin_panel: backup_admin / Backup#2024\nsmtp: mailer@acme.invalid / FAKE-DECOY-0000\n",
               "/backup/customers_full.sql": "-- DECOY dump, fake data only\nINSERT INTO customers VALUES (1,'jdoe','jdoe@acme.invalid');\n",
               "/api/keys.json": '{"note": "DECOY file", "api_key": "FAKE-DECOY-KEY-0000", "secret": "FAKE-DECOY-SECRET-0000"}\n',
               "/staff/passwords.txt": "DECOY file - fake passwords\njdoe: Welcome1\nasmith: Summer2024\n"}

PANEL = {"/admin/panel", "/admin/users", "/admin/orders", "/admin/settings", "/admin/export", "/admin/upload", "/admin/logout"}
BLOCKFILE = os.path.join(HERE, "blocked_ips.json")      # written by the dashboard's auto-block (simulated response)
BLOCKLOG = os.path.join(HERE, "blocked_hits.jsonl")
_BL = {"m": None, "d": {}}
def is_blocked(ip):
    """True if the dashboard has put this IP on the (simulated) block list. Re-read only when the file changes."""
    try:
        m = os.path.getmtime(BLOCKFILE)
        if m != _BL["m"]:
            with open(BLOCKFILE, encoding="utf-8") as f: _BL["d"] = json.load(f)
            _BL["m"] = m
    except (OSError, ValueError):
        _BL["d"] = {}; _BL["m"] = None
    return ip in _BL["d"]

SESS = set()      # session tokens issued after a successful login (memory only)

def classify(method, path, query, body, authed=False):
    if is_honey(method, path, body): return "honeytoken_access"       # checked first: bait is never legitimate traffic
    text = unquote_plus(path + "?" + query + " " + body)
    if SQLI.search(text): return "sql_injection"
    if XSS.search(text): return "xss"
    if TRAV.search(text): return "path_traversal"
    if method == "POST" and path in ("/login", "/admin/login"): return "login_bruteforce"
    if authed and path in PANEL: return "post_login_activity"        # attacker is INSIDE the admin panel
    if SENS_RE.search(path) or any(path.lower().startswith(p) for p in SENSITIVE): return "recon_scan"
    return "normal"

def record(ip, method, path, query, body, ua, status, authed=False):
    form = parse_qs(body)
    if method == "POST" and path == "/admin/upload": query = "file=" + (form.get("filename") or [""])[0][:60]
    ev = {"ts": time.time(), "t": time.strftime("%H:%M:%S"), "src_ip": ip, "method": method, "path": path[:120],
          "query": query[:200], "user_agent": ua[:120],
          "username": (form.get("username") or [""])[0][:60], "password": (form.get("password") or [""])[0][:60],
          "attack_type": classify(method, path, query, body, authed), "status": status}
    with LOCK, open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(ev) + "\n")

CSS = """body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:#f5f7fb;color:#1f2937}
nav{background:#1e3a8a;color:#fff;padding:14px 32px;display:flex;gap:26px;align-items:center}
nav b{font-size:22px;margin-right:auto}nav a{color:#dbeafe;text-decoration:none}
main{max-width:860px;margin:30px auto;padding:0 20px}.card{background:#fff;border-radius:10px;padding:20px;margin:14px 0;box-shadow:0 1px 4px #0002}
input{padding:10px;border:1px solid #cbd5e1;border-radius:6px;width:260px}button{padding:10px 20px;background:#1e3a8a;color:#fff;border:0;border-radius:6px;cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}.p{background:#fff;border-radius:10px;padding:16px;box-shadow:0 1px 4px #0002}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #e2e8f0;padding:8px;text-align:left}pre{background:#f1f5f9;padding:10px;border-radius:6px}.err{color:#b91c1c}footer{text-align:center;color:#6b7280;font-size:13px;padding:24px}"""
PRODUCTS = {1: ("Laptop Pro 14", "$899"), 2: ("Wireless Mouse", "$19"), 3: ("USB-C Dock", "$59"),
            4: ("Mechanical Keyboard", "$79"), 5: ("27-inch Monitor", "$229"), 6: ("Webcam HD", "$39")}

def page(title, body):
    return f"""<!doctype html><meta charset=utf-8><title>{html.escape(title)} - Acme Shop</title><style>{CSS}</style>
<nav><b>Acme Shop</b><a href="/">Home</a><a href="/products?id=1">Products</a><a href="/about">About</a><a href="/contact">Contact</a><a href="/admin">Admin</a></nav>
<main>{body}</main><footer>DEMO DECOY website of a thesis honeypot (localhost only). Do not enter real credentials. All requests are logged.</footer>"""

def render_public(method, path, query, body):
    q = parse_qs(query)
    if path == "/":
        cards = "".join(f"<div class=p><b>{n}</b><br>{p}<br><a href='/products?id={i}'>View</a></div>" for i, (n, p) in PRODUCTS.items())
        return 200, page("Home", f"<div class=card><h2>Welcome to Acme Shop</h2><p>Quality electronics at fair prices.</p>"
                                 f"<form action=/search><input name=q placeholder='Search products'> <button>Search</button></form></div><div class=grid>{cards}</div>")
    if path == "/products":
        try: n, p = PRODUCTS[int((q.get("id") or ["1"])[0])]
        except Exception: return 404, page("Not found", "<div class=card><h2>Product not found</h2></div>")
        return 200, page(n, f"<div class=card><h2>{n}</h2><p>Price: {p}</p><p>In stock. Ships in 2 days.</p></div>")
    if path == "/search":
        term = html.escape((q.get("q") or [""])[0][:80])
        return 200, page("Search", f"<div class=card><h2>Search results</h2><p>No products found for: <b>{term}</b></p></div>")
    if path == "/about":
        return 200, page("About", "<div class=card><h2>About Acme</h2><p>A fictional company used to demonstrate honeypot-based attack detection.</p></div>")
    if path == "/contact":
        return 200, page("Contact", "<div class=card><h2>Contact</h2><p>support@acme.invalid</p></div>")
    if path == "/robots.txt":
        return 200, "User-agent: *\nDisallow: /internal/\nDisallow: /backup/\nDisallow: /api/keys.json\nDisallow: /staff/\n"
    hp = unquote_plus(path).lower().rstrip("/")
    if hp in HONEY_FILES: return 200, "<pre>" + html.escape(HONEY_FILES[hp]) + "</pre>"
    if path in ("/admin", "/login") and method == "GET":
        return 200, page("Admin login", "<!-- TODO: remove /internal/credentials.txt before launch --><div class=card><h2>Admin login</h2><form method=post action=/login>"
                         "Username<br><input name=username><br><br>Password<br><input name=password type=password><br><br><button>Sign in</button></form></div>")
    if path in ("/login", "/admin/login") and method == "POST":
        f = parse_qs(body)
        if (f.get("username") or [""])[0] == "admin" and (f.get("password") or [""])[0] == "admin123":
            return 200, page("Admin panel", "<div class=card><h2>Login successful</h2><p>Welcome, admin. (Decoy panel: nothing real here.)</p></div>")
        return 401, page("Admin login", "<div class=card><h2>Admin login</h2><p class=err>Invalid username or password.</p><a href='/admin'>Try again</a></div>")
    return 404, page("Not found", "<div class=card><h2>404 - Page not found</h2></div>")

def tbl(head, rows):
    th = "".join(f"<th>{h}</th>" for h in head)
    tr = "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{th}</tr>{tr}</table>"

def panel(title, body):
    nav = "<a href='/admin/panel'>Dashboard</a> | <a href='/admin/users'>Users</a> | <a href='/admin/orders'>Orders</a> | <a href='/admin/settings'>Settings</a> | <a href='/admin/export'>Export</a> | <a href='/admin/upload'>Upload</a> | <a href='/admin/logout'>Log out</a>"
    return page("Admin: " + title, f"<div class=card><b>Admin panel (decoy)</b><br><small>{nav}</small></div><div class=card><h2>{title}</h2>{body}</div>")

USERS = [("1", "admin", "admin@acme.invalid", "Administrator"), ("2", "jdoe", "jdoe@acme.invalid", "Customer"),
         ("3", "asmith", "asmith@acme.invalid", "Customer"), ("4", "support", "support@acme.invalid", "Staff"), ("5", "guest", "guest@acme.invalid", "Customer")]
ORDERS = [("1001", "jdoe", "Laptop Pro 14", "$899", "Shipped"), ("1002", "asmith", "Wireless Mouse", "$19", "Paid"),
          ("1003", "guest", "USB-C Dock", "$59", "Pending"), ("1004", "jdoe", "Monitor 27in", "$249", "Delivered")]

def render(method, path, query, body, token=None):
    """Public pages + the fake admin panel. Returns (status, html, extra_headers)."""
    if method == "POST" and path in ("/login", "/admin/login"):
        f = parse_qs(body)
        if (f.get("username") or [""])[0] == "admin" and (f.get("password") or [""])[0] == "admin123":
            tok = secrets.token_hex(8); SESS.add(tok)
            return 200, page("Admin panel", "<div class=card><h2>Login successful</h2><p>Welcome, admin. (Decoy panel: nothing real here.)</p>"
                             "<p><a href='/admin/panel'>Open the admin panel</a></p></div>"), {"Set-Cookie": f"sid={tok}; Path=/; HttpOnly"}
    if path in PANEL:
        if token not in SESS: return 302, "", {"Location": "/admin"}
        if path == "/admin/panel":
            return 200, panel("Dashboard", "<p>Orders today: <b>12</b> &nbsp; New users: <b>3</b> &nbsp; Revenue: <b>$1,426</b></p><p>All data on this panel is fake.</p>"), {}
        if path == "/admin/users": return 200, panel("Users", tbl(["ID", "Username", "Email", "Role"], USERS)), {}
        if path == "/admin/orders": return 200, panel("Orders", tbl(["Order", "User", "Item", "Total", "Status"], ORDERS)), {}
        if path == "/admin/settings":
            return 200, panel("Settings", "<p>Site name: Acme Shop<br>Admin email: admin@acme.invalid<br>Maintenance mode: off</p><p><small>Read-only in this demo.</small></p>"), {}
        if path == "/admin/export":
            csv = "id,username,email\n" + "\n".join(",".join(u[:3]) for u in USERS)
            return 200, panel("Export customers", "<p>customers.csv (fake data):</p><pre>" + html.escape(csv) + "</pre>"), {}
        if path == "/admin/upload":
            if method == "POST":
                name = html.escape((parse_qs(body).get("filename") or ["file"])[0][:60])
                return 200, panel("Upload", f"<p>File <b>{name}</b> received. <small>(Nothing is saved: this is a decoy.)</small></p>"), {}
            return 200, panel("Upload", "<form method=post action=/admin/upload>File name<br><input name=filename placeholder='report.pdf'><br><br><button>Upload</button></form>"), {}
        if path == "/admin/logout":
            SESS.discard(token); return 200, page("Logged out", "<div class=card><h2>You have been logged out</h2><a href='/'>Home</a></div>"), {}
    code, out = render_public(method, path, query, body)
    return code, out, {}

class Site(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.41 (Ubuntu)"; sys_version = ""
    def log_message(self, *a): pass
    def go(self, method):
        u = urlparse(self.path); body = ""
        if method == "POST":
            body = self.rfile.read(min(int(self.headers.get("Content-Length", 0) or 0), 4096)).decode("utf-8", "replace")
        if is_blocked(self.client_address[0]):                          # simulated firewall: refuse and count, do not log as an attack
            with LOCK, open(BLOCKLOG, "a", encoding="utf-8") as f: f.write(json.dumps({"ts": time.time(), "ip": self.client_address[0]}) + "\n")
            b = b"<h1>403 Forbidden</h1><p>Your address was blocked by the honeypot auto-response (simulated).</p>"
            self.send_response(403); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(b)))
            self.end_headers(); self.wfile.write(b); return
        m = re.search(r"(?:^|;\s*)sid=([0-9a-f]+)", self.headers.get("Cookie", "")); token = m.group(1) if m else None
        authed = token in SESS and u.path in PANEL                       # evaluated BEFORE render (logout removes the token)
        code, out, hdrs = render(method, u.path, u.query, body, token)
        record(self.client_address[0], method, u.path, u.query, body, self.headers.get("User-Agent", ""), code, authed)
        b = out.encode(); self.send_response(code); self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in hdrs.items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self): self.go("GET")
    def do_POST(self): self.go("POST")

if __name__ == "__main__":
    print(f"DEMO WEBSITE (segment 1): http://localhost:{PORT}   (logging to {LOG})")
    ThreadingHTTPServer(("127.0.0.1", PORT), Site).serve_forever()      # localhost only
