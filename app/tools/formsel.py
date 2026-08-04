"""Visual HTTP login-form selector for Hydra http-post-form attacks (authorized use only).

Fetches the target page server-side, rewrites it so it can be embedded in a
same-origin iframe (srcdoc), and injects a small floating toolbar that lets the
user click the username field, password field, login button and the failure
message. The captured selection is posted back to the parent window, which
turns it into a hydra ``http-post-form`` string::

    /path:username=^USER^&password=^PASS^:F=Invalid login
"""
import re
from html import escape as html_escape
from html.parser import HTMLParser
from urllib.parse import urljoin

import httpx

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")


# --------------------------------------------------------------------------- form parsing
class _FormParser(HTMLParser):
    """Best-effort extraction of <form> blocks for the preview fallback list."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self.cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.cur = {"action": a.get("action", ""),
                        "method": (a.get("method") or "get").lower(),
                        "inputs": []}
        elif tag == "input" and self.cur is not None:
            self.cur["inputs"].append({
                "name": a.get("name", a.get("id", "")),
                "type": a.get("type", "text"),
                "placeholder": a.get("placeholder", ""),
            })
        elif tag in ("textarea", "select") and self.cur is not None:
            self.cur["inputs"].append({
                "name": a.get("name", a.get("id", "")),
                "type": tag,
                "placeholder": "",
            })

    def handle_endtag(self, tag):
        if tag == "form" and self.cur is not None:
            if self.cur["action"] or self.cur["inputs"]:
                self.forms.append(self.cur)
            self.cur = None


# ------------------------------------------------------------------ injected assets
SELECTOR_CSS = """
#homand_hv_tb{position:fixed;right:14px;bottom:14px;z-index:2147483647;width:280px;
 background:#0b1220;border:1px solid #22d3ee;border-radius:12px;color:#e2e8f0;
 font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
 box-shadow:0 10px 34px rgba(0,0,0,.65)}
#homand_hv_head{padding:8px 12px;background:#13202f;border-bottom:1px solid #223048;
 border-radius:12px 12px 0 0;font-weight:700;color:#22d3ee;cursor:pointer;
 display:flex;justify-content:space-between;align-items:center}
#homand_hv_body{padding:10px;display:flex;flex-direction:column;gap:6px}
#homand_hv_body button{font:inherit}
.homand_hv_btn{background:rgba(34,211,238,.08);border:1px solid rgba(34,211,238,.4);
 color:#cbd5e1;padding:6px 8px;border-radius:6px;cursor:pointer;text-align:left}
.homand_hv_btn:hover{background:rgba(34,211,238,.2)}
#homand_hv_err{background:#0a0f18;border:1px solid #334155;color:#e2e8f0;
 border-radius:6px;padding:6px 8px;font:inherit;width:100%;box-sizing:border-box}
#homand_hv_gen{background:#22d3ee;color:#03131a;border:none;padding:7px;border-radius:6px;
 font-weight:700;cursor:pointer}
#homand_hv_reset{background:transparent;border:1px solid #334155;color:#94a3b8;
 padding:6px 8px;border-radius:6px;cursor:pointer}
#homand_hv_status{color:#94a3b8;font-size:11px;min-height:26px;overflow-wrap:anywhere}
#homand_hv_tb code{color:#fbbf24}
.homand_hv_hl_user{outline:3px solid #22d3ee !important;outline-offset:2px !important}
.homand_hv_hl_pass{outline:3px solid #f59e0b !important;outline-offset:2px !important}
.homand_hv_hl_btn{outline:3px solid #a78bfa !important;outline-offset:2px !important}
"""

SELECTOR_JS = r"""
(function(){
if (window.__homand_hv) return; window.__homand_hv = true;
var P = "homand_hv_";
var state = {mode:null, user:null, pass:null, btn:null, action:"", method:"post", err:""};
var BASE = document.baseURI || window.location.href;

var tb = document.createElement("div");
tb.id = P+"tb";
tb.innerHTML =
  '<div id="'+P+'head"><span>Login form selector</span><span id="'+P+'min">&#8211;</span></div>'+
  '<div id="'+P+'body">'+
    '<button id="'+P+'m_user" class="homand_hv_btn">1. Pick username field</button>'+
    '<button id="'+P+'m_pass" class="homand_hv_btn">2. Pick password field</button>'+
    '<button id="'+P+'m_btn" class="homand_hv_btn">3. Pick login button</button>'+
    '<button id="'+P+'m_err" class="homand_hv_btn">4. Pick error text</button>'+
    '<input id="'+P+'err" placeholder="or type the failure message here">'+
    '<button id="'+P+'gen">Generate hydra string</button>'+
    '<button id="'+P+'reset">Reset selection</button>'+
    '<div id="'+P+'status">Pick a mode above, then click the matching element on the page.</div>'+
  '</div>';
document.body.appendChild(tb);

function $(id){ return document.getElementById(P+id); }
function status(m){ var s=$("status"); if(s) s.textContent=m; }
function setMode(m){
  state.mode = m;
  ["user","pass","btn","err"].forEach(function(k){
    var b=$("m_"+k); if(b) b.style.background = (k===m) ? "rgba(34,211,238,.35)" : "";
  });
  var msgs = {user:"Click the username input on the page.",
              pass:"Click the password input.",
              btn:"Click the LOGIN button.",
              err:"Click the text shown when login fails."};
  status(m ? msgs[m] : "");
}
function fieldName(el){
  return el.getAttribute("name") || el.id ||
         ((el.getAttribute("placeholder")||"").trim().split(/\s+/)[0]||"").toLowerCase() ||
         (el.getAttribute("type")||"field");
}
function findInput(t){
  if (t && t.tagName && /^(INPUT|TEXTAREA|SELECT)$/i.test(t.tagName)) return t;
  if (t && t.closest) { var a = t.closest("input,textarea,select"); if (a) return a; }
  if (t && t.querySelector) return t.querySelector("input,textarea,select");
  return null;
}
function formInfo(el){
  var f = (el && el.form) ? el.form : (el && el.closest ? el.closest("form") : null);
  if (f){
    var action = f.getAttribute("action");
    if (action){ try{ state.action = new URL(action, BASE).href; }catch(e){ state.action = action; } }
    state.method = (f.getAttribute("method")||"post").toLowerCase();
  }
}
function removeHl(k){
  document.querySelectorAll("."+P+"hl_"+k).forEach(function(el){
    el.classList.remove(P+"hl_"+k);
  });
}
function handlePick(t){
  var tag = (t && t.tagName || "").toLowerCase();
  if (state.mode === "user" || state.mode === "pass"){
    var inp = findInput(t);
    if (!inp){ status("That is not an input. Click a text box on the page."); return; }
    var nm = fieldName(inp);
    if (state.mode === "user"){ state.user = nm; removeHl("user"); inp.classList.add(P+"hl_user"); }
    else { state.pass = nm; removeHl("pass"); inp.classList.add(P+"hl_pass"); }
    formInfo(inp);
    status((state.mode==="user"?"Username":"Password")+' field: "'+nm+'"  (form action: '+(state.action||"-")+')');
  } else if (state.mode === "btn"){
    var b = (t && t.closest) ? t.closest("button,input[type=submit],input[type=button],[role=button]") : null;
    if (!b) b = t;
    removeHl("btn"); b.classList.add(P+"hl_btn");
    state.btn = (b.textContent || b.value || "").trim().replace(/\s+/g," ").slice(0,40);
    formInfo(b);
    status('Login button: "'+state.btn+'"');
  } else if (state.mode === "err"){
    var txt = (t.textContent || "").trim().replace(/\s+/g," ").slice(0,120);
    if (txt){ state.err = txt; $("err").value = txt; status('Error text: "'+txt+'"'); }
    else status("No text found there. Click a message like 'Invalid login'.");
  }
  setMode(null);
}
document.addEventListener("click", function(ev){
  if (!state.mode) return;
  var t = ev.target;
  if (t && t.closest && t.closest("#"+P+"tb")) return;
  ev.preventDefault(); ev.stopPropagation();
  handlePick(t);
}, true);

$("m_user").onclick = function(e){ e.preventDefault(); e.stopPropagation(); setMode("user"); };
$("m_pass").onclick = function(e){ e.preventDefault(); e.stopPropagation(); setMode("pass"); };
$("m_btn").onclick  = function(e){ e.preventDefault(); e.stopPropagation(); setMode("btn"); };
$("m_err").onclick  = function(e){ e.preventDefault(); e.stopPropagation(); setMode("err"); };
$("err").oninput = function(){ state.err = this.value.trim(); };
$("head").onclick = function(){
  var b = $("body"); b.style.display = (b.style.display==="none") ? "" : "none";
  $("min").textContent = (b.style.display==="none") ? "+" : "\u2013";
};
$("reset").onclick = function(){
  state = {mode:null,user:null,pass:null,btn:null,action:"",method:"post",err:""};
  ["user","pass","btn"].forEach(removeHl);
  $("err").value = "";
  status("Selection reset. Start again.");
};
$("gen").onclick = function(){
  if (!state.user || !state.pass){ status("Pick the username and password fields first."); return; }
  if (!state.err){ status("Set the failure message first (type it or click an error text)."); return; }
  var path = "/";
  if (state.action){
    try { var u = new URL(state.action, BASE); path = u.pathname + (u.search||""); } catch(e){}
  }
  var str = path + ":" + state.user + "=^USER^&" + state.pass + "=^PASS^:F=" + state.err;
  window.parent.postMessage({source:"homand-hydra-visual", form: str,
      action: state.action, user: state.user, pass: state.pass, err: state.err}, "*");
  status("Sent! Return to Homand and click 'Use in Hydra form'.");
};
})();
"""


# ----------------------------------------------------------------------------- main
def analyze(url, timeout=15.0):
    """Fetch *url*, return ``(rewritten_html, forms, final_url)``.

    The rewritten HTML keeps a ``<base href>`` pointing at the target (so
    relative assets load) and carries the injected selector toolbar.
    """
    with httpx.Client(http2=True, verify=False, follow_redirects=True,
                      timeout=timeout) as client:
        r = client.get(url, headers={"User-Agent": UA})
        r.raise_for_status()
    final_url = str(r.url)
    html = r.text

    parser = _FormParser()
    try:
        parser.feed(html)
    except Exception:  # noqa
        pass
    base_dir = urljoin(final_url, ".")
    forms = []
    for f in parser.forms:
        action = f["action"]
        if not action.startswith(("http://", "https://")):
            try:
                action = urljoin(base_dir, action)
            except Exception:  # noqa
                pass
        forms.append({"action": action, "method": f["method"], "inputs": f["inputs"]})

    base_tag = f'<base href="{html_escape(base_dir, quote=True)}">'
    html = re.sub(r"<base\b[^>]*>", "", html, flags=re.IGNORECASE)
    html = re.sub(r'<meta[^>]*http-equiv=["\']Content-Security-Policy["\'][^>]*>',
                  "", html, flags=re.IGNORECASE)
    head_end = html.find("</head>")
    if head_end != -1:
        html = html[:head_end] + base_tag + html[head_end:]
    elif "<html" in html[:200].lower():
        html = "<head>" + base_tag + "</head>" + html
    else:
        html = "<head>" + base_tag + "</head><html><body>" + html + "</body></html>"

    inject = "<style>" + SELECTOR_CSS + "</style><script>" + SELECTOR_JS + "</script>"
    if "</body>" in html.lower():
        html = re.sub(r"</body>", lambda m: inject + "</body>", html, count=1, flags=re.IGNORECASE)
    else:
        html = html + inject
    return html, forms, final_url
