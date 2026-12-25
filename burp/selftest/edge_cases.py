# -*- coding: utf-8 -*-
# Detection assertions for the tokenizer engine. Exits non-zero on any failure.
import sys
sys.path.insert(0, sys.argv[1])   # plugin dir
sys.path.insert(0, sys.argv[2])   # mock burp
import js_recon_burp as M

def xss(s):
    b = M.beautify(unicode(s))
    return sorted("%s:%s" % (f["sinkType"], f["severity"]) for f in M.analyze_dom_xss(b))
def sec(s):
    return sorted(f["type"] for f in M.scan_secrets(M.beautify(unicode(s))))
def ep(s):
    return sorted(f["raw"] for f in M.extract_endpoints(M.beautify(unicode(s))))

def xss_low(s):
    b = M.beautify(unicode(s))
    return sorted("%s:%s" % (f["sinkType"], f["severity"]) for f in M.analyze_dom_xss(b, None, include_low=True))
def fn(s):
    return sorted(f["name"] for f in M.extract_functions(M.beautify(unicode(s))))

CASES = [
    # location.href = ... is navigation (HIGH when tainted); element .href/.src/
    # .action is benign -> LOW, hidden unless include_low.
    ("XSS location.href=hash navigation HIGH", xss("location.href = location.hash.slice(1);"), ["location-assign:HIGH"]),
    ("XSS element.href=hash none by default", xss("a.href = location.hash.slice(1);"), []),
    ("XSS element.href=hash LOW with include_low", xss_low("a.href = location.hash.slice(1);"), ["href-assign:LOW"]),
    ("XSS window.location=q", xss("var q=new URLSearchParams(location.search).get('r'); window.location=q;"), ["location-assign:HIGH"]),
    ("XSS window.location.replace(tainted)", xss("var u=location.hash; window.location.replace(u);"), ["location.replace:HIGH"]),
    ("XSS jQuery .html(tainted)", xss("$('#a').html(location.hash);"), ["jquery-html:HIGH"]),
    ("XSS jQuery .html(static) none", xss("$('#a').html('<b>hi</b>');"), []),
    ("XSS $(tainted)", xss("$(location.hash);"), ["jquery-selector:HIGH"]),
    ("XSS el['innerHTML']", xss("el['innerHTML'] = location.hash;"), ["innerHTML:HIGH"]),
    ("XSS Function() no new", xss("Function(location.hash)();"), ["Function-constructor:HIGH"]),
    # Only a string-LITERAL first arg is a setTimeout sink. A bare variable or
    # function reference is indistinguishable from a callback and was a FP
    # source (jQuery setTimeout(process)), so it is not flagged.
    ("XSS setTimeout(string tainted)", xss("var c=location.hash; setTimeout('x='+c, 10);"), ["setTimeout-string-arg:HIGH"]),
    ("XSS setTimeout(tainted var) none", xss("var c=location.hash; setTimeout(c, 10);"), []),
    ("XSS setTimeout(fn) none", xss("var c=location.hash; setTimeout(function(){go(c)}, 10);"), []),
    ("XSS srcdoc", xss("f.srcdoc = location.hash;"), ["srcdoc:HIGH"]),
    # element .src is LOW now (hidden by default; shown with include_low).
    ("XSS iframe.src tainted none by default", xss("ifr.src = location.hash;"), []),
    ("XSS iframe.src tainted LOW with include_low", xss_low("ifr.src = location.hash;"), ["src-assign:LOW"]),
    ("XSS $el var taint", xss("var $el = location.hash; x.innerHTML=$el;"), ["innerHTML:HIGH"]),
    # Untainted eval is LOW now (hidden by default); tainted eval stays HIGH.
    ("XSS eval static none by default", xss("eval('1+1');"), []),
    ("XSS eval static LOW with include_low", xss_low("eval('1+1');"), ["eval:LOW"]),
    ("XSS eval tainted HIGH", xss("eval(location.hash);"), ["eval:HIGH"]),
    ("XSS innerHTML static none by default", xss("el.innerHTML='<b>x</b>';"), []),
    ("XSS innerHTML static shown with include_low", xss_low("el.innerHTML='<b>x</b>';"), ["innerHTML:LOW"]),
    ("FP stream.write none", xss("stream.write(buf);"), []),
    ("FP == not taint-assign", xss("var h=location.hash; if (z == h) {}; y.innerHTML=z;"), []),
    ("TOK regex literal not division", xss("var re=/innerHTML=/; el.innerHTML=location.hash;"), ["innerHTML:HIGH"]),
    ("TOK sink inside string none", xss("var s='el.innerHTML = location.hash';"), []),
    ("TOK sink inside comment none", xss("// el.innerHTML = location.hash\nvar a=1;"), []),
    ("TOK division not regex", xss("var a=b/c; var d=e/f; x.innerHTML=location.hash;"), ["innerHTML:HIGH"]),
    ("SEC sk- css none", sec("var c='sk-skeleton-loader-wrapper';"), []),
    ("SEC jwt real", sec("var t='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdZGVmZ2hpamtsbW5vcA';"), ["JWT"]),
    ("SEC hostname not jwt", sec("x = a.b.c.d.e.foo.bar.baz;"), []),
    ("SEC secret only in comment none", sec("// password = 'hunter2abc'\nvar q=1;"), []),
    ("EP template", ep("fetch(`/api/v1/users/${id}/profile`);"), ["/api/v1/users/{param}/profile"]),
    ("EP noise filtered", ep("var a='text/html', b='application/json', c='dd/mm/yyyy', d='/api/v2/orders';"), ["/api/v2/orders"]),
    ("EP url in comment none", ep("// see https://old.example.com/api/x\nvar z=1;"), []),
    ("FN sensitive", fn("function loginUser(){}; function harmless(){}; var decryptToken=function(){};"), ["decryptToken", "loginUser"]),
]

fails = 0
for name, got, exp in CASES:
    ok = got == sorted(exp)
    if not ok:
        fails += 1
    print("%-5s %-38s %s%s" % ("[OK]" if ok else "[FAIL]", name, got,
                               "" if ok else "  expected %s" % sorted(exp)))

# Special-case: postMessage handler whose event.data reaches innerHTML -> both
pm = xss("window.addEventListener('message', function(ev){ d.innerHTML = ev.data; });")
ok = any(x.startswith("message-listener:") for x in pm)
fails += 0 if ok else 1
print("%-5s %-38s %s" % ("[OK]" if ok else "[FAIL]", "XSS postMessage data->sink", pm))

def _check(name, got, exp):
    global fails
    ok = got == exp
    if not ok:
        fails += 1
    print("%-5s %-38s %s%s" % ("[OK]" if ok else "[FAIL]", name, got, "" if ok else "  expected %s" % (exp,)))

# Full absolute-URL resolution of endpoints against the JS file's own origin.
_base = "https://app.example.com/assets/js/main.js"
_check("EP resolve relative path", M.resolve_endpoint_url(_base, "/api/v1/x"), "https://app.example.com/api/v1/x")
_check("EP resolve protocol-relative", M.resolve_endpoint_url(_base, "//cdn.x.com/a.js"), "https://cdn.x.com/a.js")
_check("EP resolve absolute unchanged", M.resolve_endpoint_url(_base, "https://api.x.com/y"), "https://api.x.com/y")
_check("EP resolve keeps {param}", M.resolve_endpoint_url(_base, "/u/{param}/p"), "https://app.example.com/u/{param}/p")

# <script src> / preload harvesting from HTML.
_html = ("<script src=\"/a.js\"></script><script src='b/c.js' defer></script>"
         "<link rel=modulepreload href=/m.mjs><script>var x=1;</script>")
_check("HTML script src harvest", sorted(M.script_sources(_html)), sorted(["/a.js", "b/c.js", "/m.mjs"]))

# Taint must NOT explode across a file: one real source read through function
# calls / indexing does not taint unrelated variables (the old FP root cause).
_noexplode = ("var h=location.hash; var a=f(h); var b=obj[h]; var c=g(a)+d(b);"
              "p.innerHTML=a; q.innerHTML=b; r.innerHTML=c;")
_check("Taint no-explosion via calls/index", xss(_noexplode), [])
# But a plain alias / string-concat of a tainted var DOES carry taint.
_check("Taint alias/concat carries", xss("var h=location.hash; var a=h; var b='x='+a; z.innerHTML=b;"),
       ["innerHTML:HIGH"])

print("\nDETECTION ASSERTIONS: %s (%d failing)" % ("ALL PASS" if fails == 0 else "FAILED", fails))
sys.exit(1 if fails else 0)
