"""Packaged desktop entry point. Child modes keep the local services bundled."""
import os, sys, time, threading, webbrowser
from pathlib import Path
from aiohttp import web

ROOT = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parents[1]))


def run_backend():
    from fuzzer.api.server import main
    main()


def run_agent():
    import fl_agent.agent as agent
    web.run_app(agent.app, host="127.0.0.1", port=8765)


def run_ui_server():
    dist = ROOT / "frontend" / "dist"
    app = web.Application()
    async def proxy_api(request):
        from aiohttp import ClientSession
        target = "http://127.0.0.1:8080" + request.path_qs
        async with ClientSession() as session:
            async with session.request(request.method, target, data=await request.read(), headers={"Content-Type": request.headers.get("Content-Type", "application/json")}) as resp:
                return web.Response(body=await resp.read(), status=resp.status, content_type=resp.headers.get("Content-Type"))
    app.router.add_route("*", "/api/{tail:.*}", proxy_api)
    app.router.add_get("/", lambda r: web.FileResponse(dist / "index.html"))
    app.router.add_static("/", dist, show_index=False)
    web.run_app(app, host="127.0.0.1", port=5173)


def main():
    if "--backend" in sys.argv: return run_backend()
    if "--agent" in sys.argv: return run_agent()
    if "--ui" in sys.argv: return run_ui_server()
    exe = sys.executable
    procs = []
    try:
        for mode in ("--backend", "--agent", "--ui"):
            procs.append(__import__('subprocess').Popen([exe, mode]))
        time.sleep(2)
        try:
            import webview
            webview.create_window("Web App Fuzzer", "http://127.0.0.1:5173")
            webview.start()
        except Exception:
            webbrowser.open("http://127.0.0.1:5173")
            while any(p.poll() is None for p in procs): time.sleep(1)
    finally:
        for p in procs:
            if p.poll() is None: p.terminate()

if __name__ == "__main__": main()
