"""start_demo.py - one-click launcher for the web attack demo (no .bat needed, so Windows Smart App Control does not block it).
Double-click this file (or run:  python start_demo.py).  Keep this window open; close it (or press Ctrl+C) to stop everything.
Starts: 1) demo website :8081   2) attacker console :8082   3) honeypot dashboard :8083   and opens them in the browser."""
import os, subprocess, sys, time, webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
log = os.path.join(HERE, "web_events.jsonl")
if os.path.exists(log):
    os.remove(log)                      # fresh start, like start_web_demo.bat

FILES = ["demo_site.py", "attacker_console.py", "web_dashboard.py"]
missing = [f for f in FILES if not os.path.exists(os.path.join(HERE, f))]
if missing:
    input("Missing files next to start_demo.py: %s\nPut start_demo.py in the same folder as them. Press Enter to close." % ", ".join(missing)); sys.exit(1)

procs = [subprocess.Popen([sys.executable, f], cwd=HERE) for f in FILES]
time.sleep(2.5)
for port in (8081, 8082, 8083):
    webbrowser.open("http://localhost:%d" % port)
print("\nRunning:  website http://localhost:8081 | attacker http://localhost:8082 | dashboard http://localhost:8083")
print("Close this window (or press Ctrl+C) to stop everything.")
try:
    while True:
        time.sleep(1)
        if any(p.poll() is not None for p in procs):
            print("A server stopped (port already in use?). Close old demo windows and try again."); break
except KeyboardInterrupt:
    pass
finally:
    for p in procs:
        if p.poll() is None: p.terminate()
