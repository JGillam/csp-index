"""CSP repro server for the CSP Index 0.3.x investigation.

Serves one test page per case on http://localhost:8000/page/<case>, with the
case's policy in an enforced Content-Security-Policy header. Same handler on
:8001 and :8002, reached as http://127.0.0.1:<port>, which are cross-origin
hosts (8001 is the allowlisted host, 8002 is never listed).

What the browser did is read from the request log, so no driver is needed:
  FETCH <case>/<name>  a script or stylesheet was requested (CSP pre-request
                       checks block before the fetch, so no line = blocked)
  HIT   <case>/<name>  code or CSS ran / applied and fired its beacon
"""
import sys, threading

_lock = threading.Lock()
_print = print
def print(*a, **k):
    with _lock:
        _print(*a, **k)
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

N = "VOSYT20SImp81YScafJexg=="          # 16-byte nonce (valid under rule 8)
W = "abc123"                            # weak nonce (fails rule 8)
X = "http://127.0.0.1:8001"             # allowlisted cross-origin host
U = "http://127.0.0.1:8002"             # never-listed host

SCRIPT_CASES = {
    "S1": f"script-src 'self' {X}",
    "S2": f"script-src 'strict-dynamic' 'self' {X}",
    "S3": "script-src 'strict-dynamic' 'unsafe-inline' http: https:",
    "S4": f"script-src 'nonce-{N}' 'strict-dynamic' 'self' {X}",
    "S5": f"script-src 'nonce-{W}' 'strict-dynamic' 'unsafe-inline' 'self' {X}",
    "S6": f"default-src 'strict-dynamic' 'self' {X}; img-src *",
    "S7": "script-src 'none'; script-src-attr 'strict-dynamic' 'unsafe-inline'",
    "S8": "script-src 'nonce-' 'strict-dynamic' 'unsafe-inline' http: https:",
}
STYLE_CASES = {
    "Y1": "style-src 'self'",
    "Y2": f"style-src 'self' 'nonce-{N}'",
    "Y3": f"style-src 'nonce-{N}'",
}

def beacon(case, name):
    return f"new Image().src='/hit/{case}/{name}'"

def script_page(case):
    nonce = W if case == "S5" else N
    return f"""<!doctype html><title>{case}</title>
<script src="http://localhost:8000/js/{case}/self.js"></script>
<script src="{X}/js/{case}/allowlisted-host.js"></script>
<script>{beacon(case, 'inline-no-nonce')}</script>
<img src="/nope.png" onerror="{beacon(case, 'event-handler')}">
<script nonce="{nonce}">
  {beacon(case, 'inline-with-nonce')};
  var s = document.createElement('script');
  s.src = '{U}/js/{case}/dynamic-unlisted.js';
  document.head.appendChild(s);
</script>
"""

def style_page(case):
    box = "width:10px;height:10px;display:block"
    return f"""<!doctype html><title>{case}</title>
<link rel="stylesheet" href="http://localhost:8000/css/{case}/self.css">
<link rel="stylesheet" href="{U}/css/{case}/unlisted-host.css">
<link rel="stylesheet" nonce="{N}" href="{U}/css/{case}/nonced-unlisted-host.css">
<style>#d{{background:url(/hit/{case}/inline-style-no-nonce)}}</style>
<style nonce="{N}">#e{{background:url(/hit/{case}/inline-style-with-nonce)}}</style>
<div id="a" style="{box}"></div><div id="b" style="{box}"></div>
<div id="c" style="{box}"></div><div id="d" style="{box}"></div>
<div id="e" style="{box}"></div>
<div style="{box};background:url(/hit/{case}/style-attribute)"></div>
"""

CSS_TARGET = {"self.css": "a", "unlisted-host.css": "b", "nonced-unlisted-host.css": "c"}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, body, ctype, csp=None):
        b = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        kind = parts[0]
        if kind == "page":
            print(f"PAGE  {parts[1]} {self.headers.get('User-Agent','')[:60]}", flush=True)
            case = parts[1]
            if case in SCRIPT_CASES:
                return self.send(script_page(case), "text/html", SCRIPT_CASES[case])
            return self.send(style_page(case), "text/html", STYLE_CASES[case])
        if kind == "js":
            case, name = parts[1], parts[2][:-3]
            print(f"FETCH {case}/{name}", flush=True)
            return self.send(beacon(case, name + "-ran") + ";", "text/javascript")
        if kind == "css":
            case, name = parts[1], parts[2]
            print(f"FETCH {case}/{name}", flush=True)
            css = f"#{CSS_TARGET[name]}{{background:url(http://localhost:8000/hit/{case}/{name[:-4]}-applied)}}"
            return self.send(css, "text/css")
        if kind == "hit":
            print(f"HIT   {parts[1]}/{parts[2]}", flush=True)
        self.send_response(404)
        self.end_headers()

if __name__ == "__main__":
    for port in (8000, 8001, 8002):
        srv = ThreadingHTTPServer(("127.0.0.1", port), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()
