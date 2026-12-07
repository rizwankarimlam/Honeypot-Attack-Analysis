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

## Dashboard features
* **Early-warning banners** (last 60 s, per source IP): brute force (10+ logins), successful login with a guessed password, activity inside the admin panel, exploitation attempts (5+), reconnaissance (20+ probes).
* **Alerts mapped** to OWASP Top 10 (2021) and MITRE ATT&CK (indicative mapping).
* **Download report** (CSV or JSON). CSV cells that start with `=`, `+`, `-` or `@` are prefixed with `'` to avoid spreadsheet formula injection.
* **Honeytoken traps:** `/internal/credentials.txt`, `/backup/customers_full.sql`, `/api/keys.json`, `/staff/passwords.txt` hold only fake secrets. Any touch, or a login as the fake user `backup_admin`, is a Critical alert. Try the **Honeytoken hunt** button in the attacker console.
* **Attacker profiles:** per-IP risk score (0-100), incident report in plain language, MITRE/OWASP tags, recommended actions. The score is a heuristic (guessed login +30, honeytoken +40, admin-panel activity +20 and so on, capped at 100), not a validated model.
* **Telegram alerts:** create a bot with @BotFather (free), send it any message, then run `python setup_telegram.py` (the token is typed hidden and saved only in `telegram.json`), or copy `telegram.json.example` to `telegram.json` and fill it in by hand (or set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`). The dashboard then sends Critical and High warnings (`TELEGRAM_MIN_LEVEL=Critical` for Critical only), at most once per 120 s per alert type and IP. Without a token, alerts go to `alerts_outbox.log`. The token never appears on the dashboard, and `telegram.json` is git-ignored. Alert text is sent as plain text.
* **Auto-block (simulated):** OFF at every start. Switch it on in the dashboard; an IP whose risk score reaches 70 is written to `blocked_ips.json` and the demo site answers it with 403. Use **Unblock** to undo. No real firewall rule is created. All demo traffic comes from 127.0.0.1, so blocking it also blocks your own browser from the demo site until you unblock.
* `python evasion_test.py` measures what the rule-based detector misses (results in `../docs/EVASION_TEST.md`).
* `start_demo.py`: double-click launcher (no `.bat`, so Windows Smart App Control does not block it).

## Responsible use
The servers bind to `127.0.0.1` only and the attacker console **refuses every target except `127.0.0.1` / `localhost`**. Do not change this and do not expose these programs to a network. They exist to demonstrate detection on a decoy you own.
