# Web attack demo (three separate localhost systems)

| # | File | Role | URL |
|---|------|------|-----|
| 1 | `demo_site.py` | Decoy website "Acme Shop" (target) | http://localhost:8081 |
| 2 | `attacker_console.py` | Separate red-team console that attacks system 1 | http://localhost:8082 |
| 3 | `web_dashboard.py` | Honeypot dashboard (live view of detected attacks) | http://localhost:8083 |

Python 3 standard library only, no `pip install`. Windows: double-click `start_web_demo.bat`; any OS: run each file with `python` in its own terminal.

* The attacker console has a library of **579 distinct attack requests** (107 path scans, 300 login guesses, 72 SQL injection, 50 XSS, 50 path traversal) plus a "Full sweep" button and a manual request box.
* Detection is **rule-based** (regular expressions), so the 100% detection on this library is a property of the rules, **not** a machine-learning accuracy claim.
* One weak credential (`admin` / `admin123`) is planted on purpose. Logging in opens a **fake admin panel** (users, orders, settings, export, upload; all data is invented and nothing is saved). Every click inside it is logged as `post_login_activity` and counted on the dashboard ("Actions after login"). The attacker console has a **Post-login session** button that does this automatically.
* Optional: put a `me.png` next to `web_dashboard.py` to show a photo in the header.

## Responsible use
The servers bind to `127.0.0.1` only and the attacker console **refuses every target except `127.0.0.1` / `localhost`**. Do not change this and do not expose these programs to a network. They exist to demonstrate detection on a decoy you own.
