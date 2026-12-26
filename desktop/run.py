
"""Development desktop launcher: starts existing engine, local agent and Vite UI."""
import os, subprocess, sys, time, webbrowser
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
procs=[]
def start(args,cwd):
    p=subprocess.Popen(args,cwd=cwd)
    procs.append(p)
    return p
try:
    start([sys.executable,"-m","fuzzer.api.server"],ROOT)
    start([sys.executable,"fl_agent/agent.py"],ROOT)
    start(["npm","run","dev","--","--host","127.0.0.1"],ROOT/"frontend")
    time.sleep(2)
    try:
        import webview
        webview.create_window("Web App Fuzzer", "http://127.0.0.1:5173")
        webview.start()
    except ImportError:
        webbrowser.open("http://127.0.0.1:5173")
        print("Install pywebview for a desktop window; browser UI opened instead.")
        while all(p.poll() is None for p in procs): time.sleep(1)
finally:
    for p in procs:
        if p.poll() is None: p.terminate()
