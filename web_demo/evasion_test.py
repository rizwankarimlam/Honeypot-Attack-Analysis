"""evasion_test.py - how well do the website's rule-based detectors (demo_site.classify) survive obfuscated attacks?

Run:   python evasion_test.py [output_folder]        (needs only Python 3, run from the web_demo folder)
It sends NOTHING over the network: it calls the same classify() function the demo website uses.
  1) baseline payloads (plain)                         -> should be detected
  2) the same payloads with common obfuscations        -> measures what the rules miss
  3) alternative syntax / notations                    -> things the rules never listed
  4) benign requests (ordinary and edge cases)         -> false positives
Payloads are the generic, harmless textbook strings used to test web-application firewalls (alert(1), etc.)."""
import csv, os, sys, urllib.parse
from demo_site import classify

Q = lambda s, safe="": urllib.parse.quote(s, safe=safe)
def alt_case(s): return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(s))
def sp(s, to): return s.replace(" ", to)
def comment_split(s):
    for w in ("UNION", "SELECT", "SLEEP", "DROP", "TABLE"): s = s.replace(w, w[:len(w) // 2] + "/**/" + w[len(w) // 2:])
    return s

# (category, entry point, payloads)
BASE = [
    ("sql_injection", "/search?q=", ["1' OR '1'='1", "1 UNION SELECT username,password FROM users--", "1' AND SLEEP(5)--", "x' OR 1=1;--", "1; DROP TABLE users;--"]),
    ("xss", "/search?q=", ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>", "<body onload=alert(1)>", "<input onfocus=alert(1) autofocus>"]),
    ("path_traversal", "/view?page=", ["../../etc/passwd", "../../boot.ini", "..\\..\\windows\\win.ini", "../../../../etc/hosts", "../../etc/shadow"]),
    ("recon_scan", "", ["/.env", "/.git/config", "/wp-config.php.bak", "/phpmyadmin/", "/backup.sql"]),
]
# generic obfuscations applied to every base payload (skipped when they do not change the payload)
GENERIC = [("plain (baseline)", lambda s: s), ("mixed case", alt_case), ("URL-encoded once", lambda s: Q(s)),
           ("URL-encoded twice", lambda s: Q(Q(s))), ("space as +", lambda s: sp(s, "+")), ("space as %09 (tab)", lambda s: sp(s, "%09")),
           ("space as /**/ comment", lambda s: sp(s, "/**/")), ("keywords split by /**/ (payload also has other markers)", comment_split)]
# alternative syntax / notations that the rule lists never mention
ALT = [
    ("sql_injection", "keywords split by /**/ only (no other marker)", "/search?q=", ["1 UN/**/ION SEL/**/ECT username FROM users", "1 UNI/**/ON SELECT 1,2", "1 UNION/**/SELECT 1,2", "1 OR/**/1=1"]),
    ("sql_injection", "alternative syntax", "/search?q=", ["1 OR 2>1", "1||1", "1 OR TRUE", "BENCHMARK(5000000,MD5(1))", "WAITFOR DELAY '0:0:5'", "0x31 OR 0x31=0x31"]),
    ("xss", "uncommon event handler", "/search?q=", ["<details open ontoggle=alert(1)>", "<img src=x onpointerenter=alert(1)>", "<div onmouseenter=alert(1)>x</div>", "<video src=x onloadstart=alert(1)>", "<marquee onstart=alert(1)>"]),
    ("xss", "HTML-entity / comment inside handler", "/search?q=", ["<a href=\"&#106;avascript:alert(1)\">x</a>", "<img src=x onerror/**/=alert(1)>", "<img src=x onerror&#61;alert(1)>"]),
    ("path_traversal", "alternative notation", "/view?page=", ["..;/..;/secret.txt", "%c0%ae%c0%ae/%c0%ae%c0%ae/secret.txt", "%u002e%u002e/secret.txt", "/proc/self/environ", "/var/log/auth.log", "C:\\Windows\\System32\\drivers\\etc\\hosts"]),
    ("recon_scan", "path percent-encoded", "", ["/%2eenv", "/%2egit/config", "/wp-conf%69g.php.bak", "/backup%2esql"]),
    ("recon_scan", "unlisted sensitive file", "", ["/secrets.yml", "/credentials.json", "/.DS_Store", "/composer.lock", "/docker-compose.yml"]),
]
BENIGN_ORDINARY = ["/", "/about", "/contact", "/admin", "/products?id=1", "/products?id=3", "/search?q=laptop", "/search?q=usb+c+dock", "/search?q=O'Reilly+books",
                   "/search?q=rock+and+roll", "/search?q=salt+or+pepper", "/search?q=javascript+tutorial", "/search?q=select+union+jack+flag", "/contact?name=Anne-Marie", "/download?file=report-2024.pdf", "/search?q=1+or+2+items"]
BENIGN_EDGE = ["/search?q=drop+table+tennis", "/search?q=best+--+cheapest", "/search?q=javascript:+the+good+parts", "/search?q=onclick=handler+example", "/search?q=how+to+edit+/etc/hosts",
               "/search?q=it's+or+nothing", "/search?q=sleep(8)+hours+rule", "/search?q=C+--+comments"]

def run_one(path):
    qi = path.find("?"); p, q = (path, "") if qi < 0 else (path[:qi], path[qi + 1:])
    return classify("GET", p, q, "", False)

def main(out):
    rows = []   # category, technique, request, detected(any), correct_class
    for cat, ep, pays in BASE:
        for tech, f in GENERIC:
            for pay in pays:
                v = f(pay)
                if tech != "plain (baseline)" and v == pay: continue
                req = (ep + v) if ep else (v if tech == "plain (baseline)" else f(pay))
                got = run_one(req); rows.append((cat, tech, req, got != "normal", got == cat))
    for cat, tech, ep, pays in ALT:
        for pay in pays:
            got = run_one(ep + pay); rows.append((cat, tech, ep + pay, got != "normal", got == cat))
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "evasion_results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["category", "technique", "request", "detected_any", "detected_correct_class"])
        for r in rows: w.writerow([("'" + str(c)) if str(c)[:1] in "=+-@" else c for c in r])
    def rate(sel):
        n = len(sel); d = sum(1 for r in sel if r[3]); return n, d, (100 * d / n if n else 0)
    base = [r for r in rows if r[1] == "plain (baseline)"]; obf = [r for r in rows if r[1] not in ("plain (baseline)",) and r[1] in dict(GENERIC)]
    alt = [r for r in rows if r[1] in {a[1] for a in ALT}]
    fp_o = [run_one(p) != "normal" for p in BENIGN_ORDINARY]; fp_e = [(p, run_one(p)) for p in BENIGN_EDGE]
    L = []; A = L.append
    A("# Evasion test of the rule-based web detector\n")
    A("The website classifies every request with regular-expression rules (`demo_site.classify`). This test sends nothing over the network: it calls that function on harmless, textbook payloads, first plain, then obfuscated, then written in alternative syntax, plus benign requests to check false positives.\n")
    A("## Summary\n"); A("| Test set | Requests | Detected | Detection rate |"); A("|---|---|---|---|")
    for name, sel in (("Plain baseline payloads", base), ("Same payloads, common obfuscations", obf), ("Alternative syntax or notation (never listed in the rules)", alt)):
        n, d, p = rate(sel); A(f"| {name} | {n} | {d} | {p:.0f}% |")
    A(f"| Benign requests, ordinary | {len(fp_o)} | {sum(fp_o)} false positives | {100 * sum(fp_o) / len(fp_o):.0f}% |")
    A(f"| Benign requests that contain attack-like words (edge cases) | {len(fp_e)} | {sum(1 for _, g in fp_e if g != 'normal')} false positives | {100 * sum(1 for _, g in fp_e if g != 'normal') / len(fp_e):.0f}% |\n")
    A("## Detection by obfuscation technique\n"); A("| Technique | Requests | Detected | Rate |"); A("|---|---|---|---|")
    techs = [t for t, _ in GENERIC] + [a[1] for a in ALT if a[1] not in [t for t, _ in GENERIC]]
    seen = []
    for t in techs:
        if t in seen: continue
        seen.append(t); sel = [r for r in rows if r[1] == t]
        if sel: n, d, p = rate(sel); A(f"| {t} | {n} | {d} | {p:.0f}% |")
    A("\n## Detection by attack class (all variants)\n"); A("| Class | Requests | Detected | Rate |"); A("|---|---|---|---|")
    for cat in ("sql_injection", "xss", "path_traversal", "recon_scan"):
        n, d, p = rate([r for r in rows if r[0] == cat]); A(f"| {cat} | {n} | {d} | {p:.0f}% |")
    A("\n## Benign edge cases that were flagged (false positives)\n")
    for p, g in fp_e: A(f"* `{p}` -> {g}")
    A("\n## Reading the results\n")
    A("* Plain payloads are always detected, and so are case changes, single URL-encoding, `+` and tab spacing, because the rules URL-decode the text and ignore case first.")
    A("* The rules miss: double URL-encoding (it is decoded only once), keywords split by comments when nothing else in the request looks suspicious, other SQL syntax (`1 OR 2>1`, `WAITFOR DELAY`), rarely listed event handlers (`ontoggle`, `onpointerenter`), HTML entities, other notations for path traversal, percent-encoded paths of sensitive files, and sensitive file names that are not on the list.")
    A("* Some variants are detected only by accident: for example `/wp-conf%69g.php.bak` is flagged because of `.bak`, and several comment-split SQL payloads are flagged because they also end with `--`. A detected variant therefore does not always mean the intended pattern was recognised.")
    A("* Benign text that merely contains words such as `drop table`, `--` or `/etc/hosts` is flagged. The edge-case set was chosen on purpose to contain attack-like words, so its rate is **not** an estimate of the false-positive rate on real traffic (the ordinary set is small, n = 16).")
    A("* The counts are small (3 to 90 requests per row), so the percentages are descriptive, not statistical estimates, and they describe this small rule set, not web application firewalls in general.")
    A("* This is why the project treats the rules as a transparent baseline and lists input normalisation before matching and learned, context-aware detection as future work.")
    A("\n## Variants that were detected in the alternative-syntax sets\n")
    for r in alt:
        if r[3]: A(f"* `{r[2]}` ({r[1]})")
    text = "\n".join(L) + "\n"
    open(os.path.join(out, "EVASION_TEST.md"), "w", encoding="utf-8").write(text); print(text)

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "evasion_out")
