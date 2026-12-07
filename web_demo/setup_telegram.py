"""setup_telegram.py - one-time helper: creates telegram.json from your bot token (the token is typed hidden and stays on this PC).
Before you run it: open your bot in Telegram, press Start and send it any message (for example: hi).
Run:  python setup_telegram.py"""
import getpass, json, os, re, sys, urllib.request, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
API = os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org")

def call(token, method, data=None):
    url = f"{API}/bot{token}/{method}"
    body = urllib.parse.urlencode(data or {}).encode()          # always POST (Telegram accepts both)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=10) as r:
            return json.load(r)
    except Exception as ex:
        print("Could not reach Telegram:", str(ex).replace(token, "***")[:150]); sys.exit(1)

token = getpass.getpass("Paste your bot token (nothing is shown while you paste), then press Enter: ").strip()
if not re.fullmatch(r"\d{6,12}:[A-Za-z0-9_-]{30,}", token):
    print("That does not look like a token. A token is a NUMBER, a colon, then a long CODE, all copied together."); sys.exit(1)
me = call(token, "getMe")
if not me.get("ok"):
    print("Telegram rejected this token. If you revoked it, copy the NEW one from BotFather."); sys.exit(1)
print("Bot found: @" + me["result"].get("username", "?"))
chat = None
for u in reversed(call(token, "getUpdates").get("result", [])):
    c = (u.get("message") or {}).get("chat") or {}
    if c.get("type") == "private" and c.get("id"): chat = str(c["id"]); break
if not chat:
    print("No message found. Open your bot in Telegram, press Start, send 'hi', then run this script again."); sys.exit(1)
path = os.path.join(HERE, "telegram.json")
with open(path, "w", encoding="utf-8") as f: json.dump({"token": token, "chat_id": chat}, f)
try: os.chmod(path, 0o600)
except OSError: pass
r = call(token, "sendMessage", {"chat_id": chat, "text": "[HONEYPOT] Setup complete. Alerts will arrive here."})
print("Saved telegram.json. Test message sent. Check Telegram." if r.get("ok") else "Saved telegram.json, but the test message failed.")
