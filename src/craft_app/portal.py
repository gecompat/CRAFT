"""Evidence portal with local assets and an optional trusted intermediary."""

import json
import secrets
import socket
import ssl
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from socketserver import TCPServer
from threading import Lock
from time import monotonic

from craft_shared.network import NetworkError, configure_socket, validate

from .gateway import Gateway, check_access, endpoint
from .mcp import InvalidArguments, invoke, tools_for

_ACTIONS = {
    "search": "Search could not finish.",
    "open": "The source page could not be opened.",
    "knowledge_search": "Knowledge search could not finish.",
    "knowledge_open": "The statement could not be opened.",
    "knowledge_skills": "The skills list could not be loaded.",
    "knowledge_skill": "The skill definition could not be opened.",
    "knowledge_run": "The skill could not finish.",
    "sign_out": "Sign-out could not be confirmed.",
    "health": "The portal readiness check failed.",
    "portal": "The portal request could not finish.",
}
_GUIDANCE = {
    "400": "Check your input or reload the portal and try again.",
    "401": "Your access token was rejected or expired. Get a current token and try again.",
    "403": "It is unavailable with this session. Use a current token or ask the operator for help.",
    "404": "Reload the portal from its usual address and try again.",
    "503": "The service is temporarily unavailable. Wait a moment and try again.",
    "timeout": "The request timed out. Try again or ask the operator for help.",
    "connection": "The browser could not reach the portal. Check your connection and try again.",
    "invalid": "The portal returned an unexpected response. Reload it and try again.",
    "other": "Try again. If the problem persists, ask the operator for help.",
}
_PARTIAL = "Partial results. Some matches may be missing. Try Exact or repeat the search later."


def _feedback(operation, status):
    guidance = "timeout" if status in (408, 504) else str(status)
    return f"{_ACTIONS[operation]} {_GUIDANCE.get(guidance, _GUIDANCE['other'])}"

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
const [actions, guidance, partialMessage] = PORTAL_FEEDBACK;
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
  pending = undefined;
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
function referenceSuffix(reference){
  return reference ? " Reference: "+reference+"." : "";
}
function showFailure(path, {failure, reference}){
  const reason = failure===408 || failure===504 ? "timeout" : failure;
  statusText(actions[path.slice(1)]+" "+
    (Object.hasOwn(guidance,reason) ? guidance[reason] : guidance.other)+
    referenceSuffix(reference),true);
}
function validResult(path, result){
  if(!result || typeof result!=="object" || Array.isArray(result)) return false;
  const hasText = (item, fields) => item && fields.every(field => typeof item[field]==="string");
  switch(path){
    case "/search": return Array.isArray(result.hits) && typeof result.partial==="boolean"
      && result.hits.every(hit => hasText(hit,["document","revision","text","anchor"])
        && Number.isInteger(hit.page));
    case "/open": return hasText(result,["document","revision","text","image"])
      && Number.isInteger(result.page);
    case "/knowledge_search": return Array.isArray(result.hits)
      && result.hits.every(hit => hasText(hit,["key","text"]));
    case "/knowledge_skills": return Array.isArray(result.skills)
      && result.skills.every(skill => hasText(skill,["key","name"]));
    case "/knowledge_skill": return typeof result.claim==="string";
    case "/sign_out": return result.signed_out===true;
    default: return typeof result.text==="string";
  }
}
async function exchange(path, body, bearer, controller){
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, 120000);
  try {
    let response;
    try {
      response = await fetch(path.slice(1), {
        method:"POST", signal:controller.signal, redirect:"error", credentials:"omit",
        headers:{"Content-Type":"application/json","Authorization":"Bearer "+bearer},
        body:JSON.stringify(body)
      });
    } catch {
      return {failure:timedOut ? "timeout" : "connection"};
    }
    const header = response.headers.get("CRAFT-Reference");
    const reference = /^[a-f0-9]{32}$/.test(header ?? "") ? header : "";
    if(!response.ok){
      const outcome = response.status===500 && response.headers.get("CRAFT-Outcome")==="timeout";
      return {failure:outcome ? "timeout" : response.status, reference};
    }
    try {
      const type = response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
      const result = type==="application/json" ? await response.json() : null;
      if(validResult(path,result)) return {result, reference};
    } catch {
      if(timedOut) return {failure:"timeout", reference};
    }
    return {failure:"invalid", reference};
  } finally {
    clearTimeout(timer);
  }
}
const clear = byId("clear");
clear.onclick = async () => {
  const bearer = token.value;
  clearSession();
  if(clear.dataset.signOut && bearer){
    token.disabled = clear.disabled = true;
    statusText("Signing out…");
    try {
      const reply = await exchange("/sign_out",{},bearer,new AbortController());
      if(reply.failure) showFailure("/sign_out",reply);
      else statusText("Signed out.");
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
  const reply = await exchange(path,body,token.value,controller);
  if(pending!==controller) return;
  pending = undefined;
  if(reply.failure){
    if(reply.failure===401){
      clearSession();
      token.focus();
    }else if(section!=="pdf"){
      resetResults();
    }
    showFailure(path,reply);
    return;
  }
  try {
    show(reply.result,reply.reference);
  } catch {
    resetResults();
    showFailure(path,{failure:"invalid"});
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
  request("/search",{query:query.value.trim(),mode},(result,diagnosticReference)=>{
    const count = result.hits.length;
    const summary = (count ? count+" result"+(count===1?"":"s") : "No results. Try a different query or mode.")
      +(result.partial?" · "+partialMessage+referenceSuffix(diagnosticReference):"");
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
_PAGE = _PAGE.replace("PORTAL_FEEDBACK", json.dumps([_ACTIONS, _GUIDANCE, _PARTIAL]))


class _Server(ThreadingHTTPServer):
    allow_reuse_address = False
    allow_reuse_port = False
    tls_context = None

    def __init__(self, *args):
        self._diagnostics = deque(maxlen=128)
        self._diagnostic_lock = Lock()
        super().__init__(*args)

    def _expire_diagnostics(self, now):
        while self._diagnostics and now - self._diagnostics[0][0] >= 600:
            self._diagnostics.popleft()

    def _record(self, operation, status, category, component, cause, message):
        # No request or exception fields enter the journal. Keep failure of
        # diagnosis independent of the status and message sent to the client.
        try:
            reference = secrets.token_hex(16)
            entry = dict(reference=reference, operation=operation, status=status,
                         category=category, component=component, cause=cause, message=message)
            with self._diagnostic_lock:
                now = monotonic()
                self._expire_diagnostics(now)
                self._diagnostics.append((now, entry))
            return reference
        except Exception:
            return None

    def diagnostics(self):
        """Return recent safe events to a trusted caller holding this server object."""
        with self._diagnostic_lock:
            self._expire_diagnostics(monotonic())
            return tuple(entry.copy() for _, entry in self._diagnostics)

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
        self._record("portal", None, "transport", "http", "Cause undetermined.",
                     _feedback("portal", "connection"))


class _V6Server(_Server):
    address_family = socket.AF_INET6


class _Handler(BaseHTTPRequestHandler):
    operation = "portal"

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        return self._failure(code, "request", "http", "HTTP request rejected.")

    def _failure(self, code, category, component, cause, *, outcome=None):
        reference = self.server._record(self.operation, code, category, component, cause,
                                        _feedback(self.operation, outcome or code))
        # Denied and missing responses keep their original wire representation.
        return self._reply(code, {"error": "Request unavailable."},
                           reference=None if code in (403, 404) else reference,
                           outcome=outcome)

    def _reply(self, code, data, nonce=None, *, checks=(), reference=None, outcome=None):
        try:
            body = (data.encode("utf-8") if nonce
                    else json.dumps(data, allow_nan=False).encode("utf-8"))
        except (TypeError, ValueError, RecursionError):
            if checks:
                return self._failure(403, "unavailable", "delivery",
                                     "Protected response could not be delivered.")
            return self._failure(500, "response", "portal", "Response could not be encoded.")
        if not checks:
            return self._write_reply(code, body, nonce, reference, outcome)
        # Stage headers and body on this handler only. No status, content
        # length or protected payload reaches the socket before authorization.
        output = self.wfile
        with BytesIO() as pending:
            try:
                self.wfile = pending
                self._write_reply(code, body, nonce, reference, outcome)
                response = pending.getvalue()
            finally:
                self.wfile = output
        try:
            for verify in checks:
                verify()
        except Exception:
            return self._failure(403, "unavailable", "delivery",
                                 "Final access check did not confirm delivery. Cause undetermined.")
        output.write(response)

    def _write_reply(self, code, body, nonce, reference, outcome):
        mime = "text/html" if nonce else "application/json"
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
        if reference:
            self.send_header("CRAFT-Reference", reference)
        if outcome:
            self.send_header("CRAFT-Outcome", outcome)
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
            self.operation = "health"
            if not self._permitted(health=True):
                return self._failure(403, "rejected", "gateway", "Gateway policy rejected the request.")
            # A supervisor must never keep an idle operator session alive.
            service = self.server.service
            catalog = service.catalog if "/knowledge_search" in self.server.paths else service
            try:
                catalog.rights.check(self.server.token)
            except Exception:
                return self._failure(503, "not_ready", "session",
                                     "Session readiness check failed. Cause undetermined.")
            return self._reply(200, {"ready": True})
        if not self._permitted():
            return self._failure(403, "rejected", "gateway", "Gateway policy rejected the request.")
        if self.path != self.server.gateway.prefix + "/":
            return self._failure(404, "unavailable", "routing", "No portal route matched.")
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
        try:
            raw = self.rfile.read(min(size, 65537)) if size is not None else b""
        except TimeoutError:
            self.server._record("portal", None, "timeout", "http", "Request body timed out.",
                                _feedback("portal", "timeout"))
            raise
        if not self._permitted():
            return self._failure(403, "rejected", "gateway", "Gateway policy rejected the request.")
        prefix = self.server.gateway.prefix
        path = self.path.removeprefix(prefix)
        if not self.path.startswith(prefix) or path not in self.server.paths:
            return self._failure(404, "unavailable", "routing", "No portal route matched.")
        self.operation = path[1:]
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1 or not secrets.compare_digest(
            headers[0].encode("latin-1"), self.server.authorization
        ):
            return self._failure(401, "credentials", "session", "Bearer credential was not accepted.")
        if (size is None or size > 65536 or len(raw) != size
                or self.headers.get_content_type() != "application/json"):
            return self._failure(400, "input", "http", "Invalid request body framing or media type.")
        try:
            args = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            return self._failure(400, "input", "http", "Request body could not be read as JSON.")
        component = "session" if path == "/sign_out" else "evidence"
        if path.startswith("/knowledge_"):
            component = "knowledge"
        try:
            checks = []
            if path == "/sign_out":
                if args != {}:
                    raise InvalidArguments
                self.server.sign_out(self.server.token)
                result = {"signed_out": True}
            else:
                result = invoke(self.server.service, self.server.token, path[1:], args,
                                checks=checks)
        except InvalidArguments:
            return self._failure(400, "input", "portal", "Arguments did not match the operation.")
        except (ValueError, RecursionError):
            return self._failure(400, "rejected", component, "Operation rejected input. Cause undetermined.")
        except PermissionError:
            return self._failure(403, "unavailable", component, "Operation unavailable. Cause undetermined.")
        except TimeoutError:
            return self._failure(500, "timeout", component, "Operation timed out.", outcome="timeout")
        except Exception:
            return self._failure(500, "failed", component, "Cause undetermined.")
        reference = None
        if path == "/search" and isinstance(result, dict) and result.get("partial") is True:
            reference = self.server._record(self.operation, 200, "partial", component,
                                            "Only part of the search ran. Cause undetermined.", _PARTIAL)
        self._reply(200, result, checks=checks, reference=reference)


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
