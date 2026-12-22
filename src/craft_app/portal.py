"""Evidence portal with local assets and an optional trusted intermediary."""

import json
import secrets
import socket
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from socketserver import TCPServer

from craft_shared.network import NetworkError, configure_socket, validate

from .gateway import Gateway, check_access, endpoint
from .mcp import invoke, tools_for

_SWITCH = """
<div id="collection" role="group" aria-label="Collection">
<button id="pdf-tab" aria-pressed="true">PDFs</button>
<button id="knowledge-tab" aria-pressed="false">Knowledge</button>
<button id="skills-tab" aria-pressed="false">Skills</button>
</div>"""

_PAGE = """<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CRAFT · Evidence search</title>
<style nonce="NONCE">
*{box-sizing:border-box}
body{margin:0;color:#172f33;background:#f6f7f4;font:1rem/1.5 system-ui,sans-serif}
header{background:#19393a;color:white}
nav,main{width:min(1200px,93%);margin:auto}
nav,form,.row,.metadata{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
nav{padding:18px 0}
strong{font-size:1.2rem;letter-spacing:.13em;margin-right:auto}
strong span{color:#ffb071}
button,input{font:inherit;border:1px solid #899b99;border-radius:6px;padding:10px 14px}
button{color:inherit;background:white;cursor:pointer;font-weight:600}
button:hover{border-color:#106a60;background:#ecf7f4}
input{min-width:0;color:#172f33}
:focus-visible,input[type=radio]:focus-visible+span{outline:3px solid #bb580d;outline-offset:3px}
#token{width:min(210px,100%);padding:7px 10px}
#clear{background:none;color:white;padding:7px 10px}
#clear:hover{background:#365653;border-color:white}
#collection{display:flex;gap:6px;margin-bottom:24px;border-bottom:1px solid #c0cfcb}
#collection button{border:0;border-bottom:3px solid transparent;background:none;border-radius:0}
#collection button[aria-pressed=true]{color:#09564f;border-color:#09564f}
#inspect{margin-top:16px}
[hidden]{display:none!important}
main{padding:36px 0 64px}
h1,h2,p{margin:0}
h1{font:normal clamp(2rem,4vw,2.7rem)/1.2 Georgia,serif;letter-spacing:-.03em}
h2{font-size:1.15rem;overflow-wrap:anywhere}
.row{justify-content:space-between}
fieldset{display:flex;padding:3px;background:#e4e9e5;border:0;border-radius:8px;margin:0}
fieldset span{display:block;cursor:pointer;padding:7px 14px;border-radius:5px;font-weight:600}
input:checked+span{background:white;color:#09564f;box-shadow:0 1px 3px #18313030}
input[type=radio],legend,.hidden{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
form{margin-top:22px;gap:8px}
#query{flex:1;padding:13px 15px;font-size:1.1rem;width:100%}
#submit{padding:14px 22px;background:#096457;border-color:#096457;color:white}
#submit:hover{background:#094f46}
#status{padding:14px 0;color:#45605e}
#status.error{color:#9e340f;font-weight:600}
#workspace{display:grid;grid-template-columns: minmax(0,2fr) minmax(0,3fr);gap:24px;align-items:start}
section,article{background:white;border:1px solid #d5dfda;border-radius:9px;padding:20px;min-width:0}
section p,article p{margin-top:10px}
ol{list-style:none;padding:0;margin:0}
li+li{margin-top:10px}
.hit{width:100%;text-align:left;padding:16px;border-color:#d5dfda;font-weight:400;overflow-wrap:anywhere}
.hit[aria-pressed=true]{background:#e2f2eb;border-color:#11685d;box-shadow:inset 4px 0 #11685d}
.metadata{font-size:.875rem;gap:6px;color:#405f5b;margin:4px 0 8px;overflow-wrap:anywhere}
.hit b{display:block}
#pageText{white-space:pre-wrap;overflow-wrap:anywhere}
img{display:block;width:100%;height:auto;margin-top:16px;border:1px solid #d5dfda}
@media(max-width:720px){
  nav{gap:8px}strong{width:100%}#token{flex:1}
  #workspace{grid-template-columns:minmax(0,1fr);gap:12px}
  main{padding-top:24px}fieldset span{padding:7px 10px}
  #submit{padding-inline:14px}
}
</style></head>
<body>
<header><nav aria-label="Session"><strong><span>◩</span> CRAFT</strong>
<label for="token">Access token</label>
<input id="token" type="password" autocomplete="off" spellcheck="false" required>
<!--session-button--></nav></header>
<main>
<!--collection-->
<div class="row"><h1>Search evidence</h1>
<fieldset><legend>Search mode</legend>
<label><input name="mode" value="hybrid" type="radio" checked><span>Hybrid</span></label>
<label><input name="mode" value="exact" type="radio"><span>Exact</span></label>
<label><input name="mode" value="semantic" type="radio"><span>Semantic</span></label>
</fieldset></div>
<form id="search"><label class="hidden" for="query">Search query</label>
<input id="query" type="search" autocomplete="off" placeholder="Enter a phrase or topic" required>
<button id="submit">Search</button></form>
<p id="status" role="status">Enter your access token and a search query.</p>
<div id="workspace">
<div><section id="guide"><h2>Choose a search mode</h2>
<p><b>Hybrid</b> combines terms and meaning.</p>
<p><b>Exact</b> looks for matching text.</p>
<p><b>Semantic</b> finds related concepts.</p></section>
<ol id="hits" aria-label="Search results"></ol></div>
<article id="evidence" aria-label="Evidence viewer" tabindex="-1">
<h2>Source page</h2><p>Select a result to read its text and see the original page.</p>
</article></div></main>
<script nonce="NONCE">
"use strict";
const byId = id => document.getElementById(id);
const token = byId("token"), query = byId("query"), hits = byId("hits");
const viewer = byId("evidence"), statusLine = byId("status");
let pending, section = "pdf";
function element(type, text, cls=""){
  const item = document.createElement(type);
  item.textContent = text;
  if(cls) item.className = cls;
  return item;
}
function statusText(message, error=false){
  statusLine.textContent = message;
  statusLine.classList.toggle("error", error);
}
function resetResults(){
  pending?.abort();
  hits.replaceChildren();
  byId("guide").hidden = section!=="pdf";
  const [title,tip] = {
    pdf:["Source page","Select a result to inspect its source."],
    knowledge:["Statement","Choose a result to check its current text."],
    skills:["Skill result","Choose a skill to get its current answer."]
  }[section];
  viewer.replaceChildren(element("h2",title),element("p",tip));
}
function clearSession(){
  token.value = query.value = "";
  resetResults();
  statusText("Enter your access token and a search query.");
}
const clear = byId("clear");
clear.onclick = async () => {
  const bearer = token.value;
  clearSession();
  if(clear.dataset.signOut && bearer){
    token.disabled = clear.disabled = true;
    statusText("Signing out…");
    try {
      const response = await fetch("sign_out", {
        method:"POST", redirect:"error", credentials:"omit",
        headers:{"Content-Type":"application/json","Authorization":"Bearer "+bearer},
        body:"{}"
      });
      if(!response.ok || (await response.json()).signed_out!==true) throw new Error();
      statusText("Signed out.");
    } catch {
      statusText("Could not confirm sign-out.",true);
    } finally {
      token.disabled = clear.disabled = false;
    }
  }
  token.focus();
};
window.addEventListener("pagehide", clearSession);
token.oninput = () => {
  resetResults();
  statusText(section==="skills" ? "Select Skills to refresh the list." : "Enter a query to search.");
};
async function request(path, body, show){
  pending?.abort();
  const controller = new AbortController();
  pending = controller;
  try {
    const response = await fetch(path.slice(1), {
      method:"POST", signal:controller.signal, redirect:"error", credentials:"omit",
      headers:{"Content-Type":"application/json","Authorization":"Bearer "+token.value},
      body:JSON.stringify(body)
    });
    if(controller.signal.aborted) return;
    if(!response.ok){
      if(section!=="pdf") resetResults();
      statusText(response.status===401 ? "Check your access token." :
        "Request unavailable. Check your input or try again.",true);
      return;
    }
    const result = await response.json();
    if(!controller.signal.aborted) show(result);
  } catch {
    if(!controller.signal.aborted){
      if(section!=="pdf") resetResults();
      statusText("Could not load results. Check your connection and try again.",true);
    }
  }
}
function reference(item){
  return element("span","Revision "+item.revision+" · Page "+item.page,"metadata");
}
function openPage(hit, button, summary){
  for(const other of hits.querySelectorAll("button")) other.setAttribute("aria-pressed","false");
  viewer.replaceChildren(element("h2","Source page"));
  statusText("Opening page…");
  request("/open",{anchor:hit.anchor},page=>{
    button.setAttribute("aria-pressed","true");
    const text = element("p",page.text), image = document.createElement("img");
    text.id = "pageText";
    image.alt = "Source image of page "+page.page+" in "+page.document;
    image.onerror = () => image.replaceWith(element("p","Page image unavailable."));
    image.src = "data:image/png;base64,"+page.image;
    viewer.replaceChildren(element("h2",page.document),reference(page),text,image);
    statusText(summary);
    viewer.focus();
  });
}
function selectSection(next){
  section = next;
  for(const name of ["pdf","knowledge","skills"]){
    byId(name+"-tab").setAttribute("aria-pressed",String(name===section));
  }
  resetResults();
  query.value = "";
  document.querySelector("h1").textContent = {
    pdf:"Search evidence", knowledge:"Search knowledge", skills:"Available skills"
  }[section];
  document.querySelector("fieldset").hidden = section!=="pdf";
  byId("search").hidden = section==="skills";
  if(section==="skills"){
    statusText("Enter your access token and select Skills.");
    if(token.reportValidity()) loadKnowledge(true);
  }else{
    statusText("Enter a query to search.");
    query.focus();
  }
}
if(byId("collection")){
  for(const name of ["pdf","knowledge","skills"]){
    byId(name+"-tab").onclick = () => selectSection(name);
  }
}
function loadKnowledge(skills){
  statusText(skills ? "Loading skills…" : "Searching…");
  request(skills?"/knowledge_skills":"/knowledge_search",skills?{}:{query:query.value.trim()},data=>{
    const items = skills ? data.skills : data.hits;
    statusText(items.length ? (skills ? "Select a skill to run it." : "Select a statement to open it.")
                            : (skills ? "No skills available." : "No results."));
    for(const entry of items){
      const item = element("li"), button = element("button",skills ? entry.name : entry.text,"hit");
      button.setAttribute("aria-pressed","false");
      button.onclick = () => {
        for(const other of hits.querySelectorAll("button")) other.setAttribute("aria-pressed","false");
        viewer.replaceChildren();
        statusText("Checking access…");
        request(skills?"/knowledge_run":"/knowledge_open",{key:entry.key},result=>{
          button.setAttribute("aria-pressed","true");
          const text = element("p",result.text);
          text.id = "pageText";
          viewer.replaceChildren(element("h2",skills ? entry.name : "Statement"),text);
          if(skills){
            const inspect = element("button","Inspect definition");
            inspect.id = "inspect";
            inspect.onclick = () => request("/knowledge_skill",{key:entry.key},info=>{
              inspect.replaceWith(element("p","Statement reference: "+info.claim,"metadata"));
            });
            viewer.append(inspect);
          }
          statusText(skills ? "Skill complete." : "Statement opened.");
          viewer.focus();
        });
      };
      item.append(button);
      hits.append(item);
    }
  });
}
byId("search").onsubmit = event=>{
  event.preventDefault();
  resetResults();
  if(!token.reportValidity()) return;
  if(!query.value.trim()){statusText("Enter a search query.",true);query.focus();return;}
  if(section==="knowledge") return loadKnowledge(false);
  statusText("Searching…");
  const mode = document.querySelector("input[name=mode]:checked").value;
  request("/search",{query:query.value.trim(),mode},result=>{
    const count = result.hits.length;
    const summary = (count ? count+" result"+(count===1?"":"s") : "No results. Try a different query or mode.")
      +(result.partial?" · Partial results. Some sources were unavailable.":"");
    statusText(summary);
    byId("guide").hidden = count>0;
    for(const hit of result.hits){
      const item = document.createElement("li"), button = element("button","","hit");
      button.setAttribute("aria-pressed","false");
      button.append(element("b",hit.document),reference(hit),element("span",hit.text));
      button.onclick = () => openPage(hit,button,summary);
      item.append(button);
      hits.append(item);
    }
  });
};
</script></body></html>"""


class _Server(ThreadingHTTPServer):
    allow_reuse_address = False
    allow_reuse_port = False
    tls_context = None

    def finish_request(self, request, client_address):
        if self.tls_context is None:
            return super().finish_request(request, client_address)
        # Handshake in the worker, never on the shared accept loop.
        request.settimeout(5)
        with self.tls_context.wrap_socket(request, server_side=True) as secure:
            super().finish_request(secure, client_address)

    def server_bind(self):
        configure_socket(self.socket)
        # Skip HTTPServer's reverse lookup. Only numeric bind addresses are used.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        # Socket failures must not produce tracebacks or access logs.
        pass


class _V6Server(_Server):
    address_family = socket.AF_INET6


class _Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self._reply(code, {"error": "Request unavailable."})

    def _reply(self, code, data, nonce=None, *, checks=()):
        if not checks:
            return self._write_reply(code, data, nonce)
        # Stage headers and body on this handler only. No status, content
        # length or protected payload reaches the socket before authorization.
        output = self.wfile
        with BytesIO() as pending:
            try:
                self.wfile = pending
                self._write_reply(code, data, nonce)
                response = pending.getvalue()
            finally:
                self.wfile = output
        try:
            for verify in checks:
                verify()
        except Exception:
            return self.send_error(403)
        output.write(response)

    def _write_reply(self, code, data, nonce):
        if nonce:
            body = data.encode("utf-8")
            mime = "text/html"
        else:
            body = json.dumps(data, allow_nan=False).encode("utf-8")
            mime = "application/json"
        policy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        if nonce:
            policy += (f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
                       "; connect-src 'self'; img-src data:")
        self.send_response_only(code)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", policy)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if code == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _permitted(self, *, health=False):
        # BaseHTTPRequestHandler normalizes a leading double slash. Require
        # the same exact path before and after parsing.
        return (self.requestline.split()[1] == self.path
                and self.server.gateway.permits(self.client_address[0], self.command,
                                                self.headers, health=health))

    def do_GET(self):
        if self.path == "/health" and self.server.gateway.configured:
            if not self._permitted(health=True):
                return self.send_error(403)
            # A supervisor must never keep an idle operator session alive.
            service = self.server.service
            catalog = service.catalog if "/knowledge_search" in self.server.paths else service
            try:
                catalog.rights.check(self.server.token)
            except Exception:
                return self.send_error(503)
            return self._reply(200, {"ready": True})
        if not self._permitted():
            return self.send_error(403)
        if self.path != self.server.gateway.prefix + "/":
            return self.send_error(404)
        nonce = secrets.token_urlsafe(24)
        switch = _SWITCH if "/knowledge_search" in self.server.paths else ""
        button = ('<button id="clear" type="button" data-sign-out="true">Sign out</button>'
                  if self.server.sign_out else '<button id="clear" type="button">Clear</button>')
        self._reply(200, _PAGE.replace("<!--collection-->", switch)
                    .replace("<!--session-button-->", button).replace("NONCE", nonce), nonce)

    def do_POST(self):
        # Drain a single bounded body before an early rejection. Windows may
        # otherwise reset the connection before the error reaches the caller.
        sizes = self.headers.get_all("Content-Length", [])
        size = None
        if ("Transfer-Encoding" not in self.headers and len(sizes) == 1
                and sizes[0].isascii() and sizes[0].isdigit() and len(sizes[0]) <= 5):
            size = int(sizes[0])
        raw = self.rfile.read(min(size, 65537)) if size is not None else b""
        if not self._permitted():
            return self.send_error(403)
        prefix = self.server.gateway.prefix
        path = self.path.removeprefix(prefix)
        if not self.path.startswith(prefix) or path not in self.server.paths:
            return self.send_error(404)
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1 or not secrets.compare_digest(
            headers[0].encode("latin-1"), self.server.authorization
        ):
            return self.send_error(401)
        if (size is None or size > 65536 or len(raw) != size
                or self.headers.get_content_type() != "application/json"):
            return self.send_error(400)
        try:
            args = json.loads(raw.decode("utf-8"))
            checks = []
            if path == "/sign_out":
                if args != {}:
                    return self.send_error(400)
                self.server.sign_out(self.server.token)
                result = {"signed_out": True}
            else:
                result = invoke(self.server.service, self.server.token, path[1:], args,
                                checks=checks)
        except (ValueError, RecursionError):
            return self.send_error(400)
        except PermissionError:
            return self.send_error(403)
        except Exception:
            return self.send_error(500)
        self._reply(200, result, checks=checks)


def serve(service, token, port=0, *, config=None, local_sign_out=False, supervised_startup=False):
    """Bind exactly one listener. The caller owns serve_forever, shutdown and close."""
    if not token or not token.isascii() or not token.isprintable() or " " in token:
        raise ValueError("A valid access token is required.")
    address = "127.0.0.1"
    if config is not None:
        if local_sign_out:
            raise ValueError("Session sign-out requires the local portal.")
        if port:
            raise ValueError("Specify the portal port only in the configuration.")
        config = validate(config)
        address, port = endpoint(config)
        if ("knowledge" in config.get("modules", ())) != callable(
                getattr(service, "knowledge_request", None)):
            raise ValueError("Knowledge configuration does not match the service.")
    paths = {"/" + tool["name"] for tool in tools_for(service)}
    sign_out = None
    if local_sign_out:
        catalog = service.catalog if "/knowledge_search" in paths else service
        sign_out = catalog.rights.sign_out
        paths.add("/sign_out")
    server_type = _V6Server if ":" in address else _Server
    try:
        server = server_type((address, port), _Handler)
    except OSError:
        if config is None:
            raise
        family = "IPv6" if ":" in address else "IPv4"
        raise NetworkError(f"portal {family} port {port}: cannot listen. "
                           "Check the address and permissions or choose another port.") from None
    try:
        server.gateway = Gateway(address, server.server_port, config)
        if server.gateway.tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                # Never prompt for an encrypted private key on supervised stdin.
                context.load_cert_chain(**server.gateway.tls, password=lambda: b"")
            except (OSError, ValueError):
                raise NetworkError("Portal TLS unavailable. Check certificate and private key.") from None
            server.tls_context = context
        server.service = service
        server.paths = paths
        server.sign_out = sign_out
        server.token = token
        server.authorization = ("Bearer " + token).encode("ascii")
        if config is not None:
            catalog = service.catalog if "/knowledge_search" in paths else service
            if supervised_startup and getattr(getattr(catalog, "db", None), "_gate", None) is not None:
                from .update_plan_live import supervised_readiness

                if not supervised_readiness(catalog, token, knowledge="/knowledge_search" in paths):
                    check_access(server)
            else:
                check_access(server)
    except BaseException:
        server.server_close()
        raise
    return server
