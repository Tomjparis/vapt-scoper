"""Pure logic for surface mapping: who is who on the network, which technology
a site runs, endpoints named inside JavaScript, and DNS/TLS facts.

Nothing here touches a browser or the database, so it is easy to test."""

from __future__ import annotations

import re
import socket
import ssl
import subprocess
from urllib.parse import urlsplit

# ----------------------------------------------------------------- hosts
# substring of host -> (vendor, category). Category "tracker" means analytics,
# advertising or session replay: noise for an application's own flows.
VENDORS = [
    ("google-analytics", "Google Analytics", "tracker"),
    ("analytics.google", "Google Analytics", "tracker"),
    ("googletagmanager", "Google Tag Manager", "tracker"),
    ("doubleclick", "Google Ads", "tracker"),
    ("googleadservices", "Google Ads", "tracker"),
    ("googlesyndication", "Google Ads", "tracker"),
    ("facebook.", "Meta", "tracker"), ("fbcdn", "Meta", "cdn"),
    ("snapchat", "Snap", "tracker"), ("sc-static.net", "Snap", "tracker"),
    ("bing.com", "Microsoft Ads", "tracker"), ("clarity.ms", "Microsoft Clarity", "tracker"),
    ("appsflyer", "AppsFlyer", "tracker"), ("onelink.me", "AppsFlyer", "tracker"),
    ("moengage", "MoEngage", "tracker"), ("mgid.com", "MGID", "tracker"),
    ("tapad", "Tapad", "tracker"), ("hotjar", "Hotjar", "tracker"),
    ("segment.", "Segment", "tracker"), ("mixpanel", "Mixpanel", "tracker"),
    ("amplitude", "Amplitude", "tracker"), ("sentry.io", "Sentry", "monitoring"),
    ("newrelic", "New Relic", "monitoring"), ("datadoghq", "Datadog", "monitoring"),
    ("openai.com", "OpenAI", "tracker"), ("linkedin.com", "LinkedIn", "tracker"),
    ("twitter.com", "X", "tracker"), ("ads-twitter", "X", "tracker"),
    ("tiktok", "TikTok", "tracker"), ("criteo", "Criteo", "tracker"),
    ("firebase", "Firebase", "saas"), ("googleapis.com", "Google APIs", "saas"),
    ("gstatic.com", "Google static", "cdn"), ("google.com", "Google", "saas"),
    ("google.co", "Google", "saas"),
    ("youtube", "YouTube", "saas"), ("ytimg.com", "YouTube", "cdn"),
    ("cloudflare", "Cloudflare", "cdn"), ("cloudfront.net", "AWS CloudFront", "cdn"),
    ("akamai", "Akamai", "cdn"), ("fastly", "Fastly", "cdn"),
    ("jsdelivr", "jsDelivr", "cdn"), ("unpkg.com", "unpkg", "cdn"),
    ("cdnjs", "cdnjs", "cdn"), ("fonts.g", "Google Fonts", "cdn"),
    ("razorpay", "Razorpay", "payments"), ("juspay", "Juspay", "payments"),
    ("stripe.com", "Stripe", "payments"), ("paytm", "Paytm", "payments"),
    ("freshchat", "Freshchat", "support"), ("freshdesk", "Freshdesk", "support"),
    ("zendesk", "Zendesk", "support"), ("intercom", "Intercom", "support"),
    ("a.run.app", "Google Cloud Run", "saas"),
]

STATIC_SUFFIXES = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
                   ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm",
                   ".mp3", ".map", ".avif", ".bmp", ".pdf")
STATIC_MIME_PREFIXES = ("image/", "font/", "video/", "audio/", "text/css",
                        "application/font", "text/javascript",
                        "application/javascript", "application/x-javascript")


def vendor_of(host: str):
    host = host.lower()
    for needle, vendor, category in VENDORS:
        if needle in host:
            return vendor, category
    return None


def in_family(host: str, app_host: str) -> bool:
    base = app_host.lower().removeprefix("www.")
    host = host.lower()
    return host == base or host.endswith("." + base)


def classify_call(host: str, path: str, method: str, mime: str, app_host: str) -> str:
    """One of: static, tracker, vendor, app-api, backend-api, page."""
    path_l = path.lower()
    mime = (mime or "").lower()
    if path_l.endswith(STATIC_SUFFIXES) or mime.startswith(STATIC_MIME_PREFIXES):
        return "static"
    vendor = vendor_of(host)
    if vendor:
        return "tracker" if vendor[1] == "tracker" else "vendor"
    api_like = (method not in ("GET", "HEAD", "OPTIONS") or "json" in mime
                or "/api" in path_l or re.search(r"/v\d+(/|$)", path_l) is not None
                or "graphql" in path_l or host.split(".")[0].startswith("api")
                or "-api" in host)
    if in_family(host, app_host):
        return "app-api" if api_like else "page"
    return "backend-api" if api_like else "static"


# --------------------------------------------------------- technology rules
# Each rule: name, category and any of: header (name, regex on value),
# cookie (regex on cookie name), js (global present), html (regex), url (regex
# on a script/asset/request URL).
RULES = [
    # frameworks
    {"name": "Next.js", "cat": "Web framework", "js": "__NEXT_DATA__", "url": r"/_next/static/"},
    {"name": "React", "cat": "JavaScript library", "js": "__REACT__", "html": r"data-reactroot|__reactFiber|_reactRoot"},
    {"name": "Nuxt", "cat": "Web framework", "js": "__NUXT__", "url": r"/_nuxt/"},
    {"name": "Vue.js", "cat": "JavaScript library", "js": "__VUE__", "html": r"data-v-[0-9a-f]{6,}"},
    {"name": "Angular", "cat": "Web framework", "html": r"ng-version=|<app-root"},
    {"name": "Gatsby", "cat": "Web framework", "js": "___gatsby"},
    {"name": "Svelte/SvelteKit", "cat": "Web framework", "html": r"svelte-[a-z0-9]{5,}|/_app/immutable/"},
    {"name": "jQuery", "cat": "JavaScript library", "js": "jQuery", "url": r"jquery[-.0-9]*(\.min)?\.js"},
    {"name": "Webpack", "cat": "Build tool", "js": "__WEBPACK__", "url": r"webpack[-.\w]*\.js|webpackChunk"},
    {"name": "Vite", "cat": "Build tool", "url": r"/@vite/|/assets/index-[\w-]{6,}\.js"},
    {"name": "WordPress", "cat": "CMS", "html": r"/wp-content/|/wp-includes/|name=\"generator\" content=\"WordPress"},
    {"name": "Drupal", "cat": "CMS", "header": ("x-generator", r"Drupal"), "html": r"Drupal\.settings"},
    {"name": "Shopify", "cat": "E-commerce", "js": "Shopify", "url": r"cdn\.shopify\.com"},
    {"name": "Bootstrap", "cat": "UI framework", "url": r"bootstrap[-.\w]*\.(css|js)"},
    {"name": "Tailwind CSS", "cat": "UI framework", "html": r"class=\"[^\"]*\b(flex|grid)\b[^\"]*\b(items-center|justify-between|gap-\d)\b"},
    {"name": "Material UI", "cat": "UI framework", "html": r"class=\"[^\"]*\bMui[A-Z]\w+"},
    {"name": "MathJax", "cat": "JavaScript library", "url": r"mathjax", "js": "MathJax"},
    # servers / languages
    {"name": "nginx", "cat": "Web server", "header": ("server", r"nginx")},
    {"name": "Apache HTTP Server", "cat": "Web server", "header": ("server", r"Apache")},
    {"name": "Microsoft IIS", "cat": "Web server", "header": ("server", r"IIS")},
    {"name": "OpenResty", "cat": "Web server", "header": ("server", r"openresty")},
    {"name": "Envoy", "cat": "Proxy", "header": ("server", r"envoy")},
    {"name": "Caddy", "cat": "Web server", "header": ("server", r"Caddy")},
    {"name": "Express", "cat": "Web framework", "header": ("x-powered-by", r"Express"), "cookie": r"^connect\.sid$"},
    {"name": "PHP", "cat": "Language", "header": ("x-powered-by", r"PHP"), "cookie": r"^PHPSESSID$"},
    {"name": "ASP.NET", "cat": "Web framework", "header": ("x-powered-by", r"ASP\.NET"), "cookie": r"^ASP\.NET_SessionId$"},
    {"name": "Java (servlet)", "cat": "Language", "cookie": r"^JSESSIONID$"},
    {"name": "Django", "cat": "Web framework", "cookie": r"^csrftoken$"},
    {"name": "Ruby on Rails", "cat": "Web framework", "cookie": r"^_[a-z_]+_session$", "header": ("x-powered-by", r"Phusion")},
    {"name": "Laravel", "cat": "Web framework", "cookie": r"^laravel_session$"},
    {"name": "Gunicorn", "cat": "Web server", "header": ("server", r"gunicorn")},
    # CDN / WAF / hosting
    {"name": "Cloudflare", "cat": "CDN / WAF", "header": ("server", r"cloudflare"), "cookie": r"^__cf_bm$|^cf_clearance$"},
    {"name": "Cloudflare Turnstile", "cat": "Bot protection", "url": r"challenges\.cloudflare\.com/turnstile"},
    {"name": "AWS CloudFront", "cat": "CDN", "header": ("via", r"CloudFront"), "present": "x-amz-cf-id"},
    {"name": "AWS Elastic Load Balancer", "cat": "Load balancer", "cookie": r"^AWSALB(CORS)?$|^AWSELB$"},
    {"name": "Amazon S3", "cat": "Storage", "header": ("server", r"AmazonS3")},
    {"name": "Akamai", "cat": "CDN / WAF", "header": ("server", r"AkamaiGHost"), "cookie": r"^(ak_bmsc|bm_sz)$"},
    {"name": "Fastly", "cat": "CDN", "header": ("x-served-by", r"cache-"), "present": "x-fastly-request-id"},
    {"name": "Vercel", "cat": "Hosting", "header": ("server", r"Vercel"), "present": "x-vercel-id"},
    {"name": "Netlify", "cat": "Hosting", "header": ("server", r"Netlify"), "present": "x-nf-request-id"},
    {"name": "Azure Front Door", "cat": "CDN / WAF", "present": "x-azure-ref"},
    {"name": "Google Cloud", "cat": "Hosting", "header": ("server", r"Google Frontend|gws|ESF")},
    {"name": "Imperva", "cat": "CDN / WAF", "cookie": r"^(visid_incap|incap_ses)_"},
    # analytics / marketing / support (collected for completeness)
    {"name": "Google Tag Manager", "cat": "Tag manager", "js": "google_tag_manager", "url": r"googletagmanager\.com/gtm"},
    {"name": "Google Analytics", "cat": "Analytics", "js": "ga", "cookie": r"^_ga(_|$)", "url": r"google-analytics\.com|gtag/js"},
    {"name": "Facebook Pixel", "cat": "Advertising", "js": "fbq", "cookie": r"^_fbp$"},
    {"name": "Microsoft Clarity", "cat": "Analytics", "cookie": r"^_clck$", "url": r"clarity\.ms"},
    {"name": "Hotjar", "cat": "Analytics", "js": "hj", "url": r"hotjar"},
    {"name": "MoEngage", "cat": "Marketing automation", "url": r"moengage"},
    {"name": "AppsFlyer", "cat": "Marketing attribution", "url": r"appsflyer"},
    {"name": "Sentry", "cat": "Error monitoring", "js": "__SENTRY__", "url": r"sentry"},
    {"name": "Grafana Faro", "cat": "Monitoring", "url": r"faro", "js": "faro"},
    {"name": "Unleash", "cat": "Feature flags", "url": r"unleash"},
    {"name": "Firebase", "cat": "Backend as a service", "url": r"firebase(io|app|installations|remoteconfig)?\.googleapis|firebase"},
    {"name": "Juspay", "cat": "Payments", "url": r"juspay"},
    {"name": "Razorpay", "cat": "Payments", "url": r"razorpay"},
    {"name": "Freshchat", "cat": "Customer support", "url": r"freshchat"},
    {"name": "Cookie Consent", "cat": "Privacy", "url": r"cookieconsent"},
]

# JS globals worth checking in the page (names only; values are never read)
JS_PROBES = sorted({r["js"] for r in RULES if "js" in r})

# response headers whose VALUE is kept (they name software), and headers whose
# mere presence identifies a vendor. No other header is stored.
HEADER_VALUES = ("server", "x-powered-by", "via", "x-generator", "x-aspnet-version",
                 "x-served-by")
HEADER_PRESENCE = ("x-amz-cf-id", "x-amz-cf-pop", "cf-ray", "x-vercel-id", "x-nf-request-id",
                   "x-azure-ref", "x-fastly-request-id", "x-akamai-transformed",
                   "strict-transport-security", "content-security-policy", "x-frame-options",
                   "x-content-type-options", "referrer-policy", "permissions-policy",
                   "x-xss-protection", "access-control-allow-origin")


def allowlisted_headers(headers: dict) -> dict:
    out = {}
    for name, value in headers.items():
        n = name.lower()
        if n in HEADER_VALUES:
            out[n] = " ".join(str(value).split())[:120]
        elif n in HEADER_PRESENCE:
            out[n] = "present"
    return out


def fingerprint(signals: dict) -> list[dict]:
    """signals: headers {name: value}, cookies [names], globals [names],
    html str, urls [str]. Returns technologies with the evidence for each."""
    headers = {k.lower(): v for k, v in signals.get("headers", {}).items()}
    cookies, globs = signals.get("cookies", []), set(signals.get("globals", []))
    html, urls = signals.get("html", ""), signals.get("urls", [])
    found: dict[str, dict] = {}

    def hit(rule, how):
        item = found.setdefault(rule["name"], {"name": rule["name"], "category": rule["cat"],
                                               "evidence": []})
        if how not in item["evidence"]:
            item["evidence"].append(how)

    for rule in RULES:
        if "header" in rule:
            name, pattern = rule["header"]
            if name in headers and re.search(pattern, headers[name], re.I):
                hit(rule, f"header {name}: {headers[name]}")
        if "present" in rule and headers.get(rule["present"]):
            hit(rule, f"header {rule['present']} present")
        if "cookie" in rule:
            for c in cookies:
                if re.search(rule["cookie"], c):
                    hit(rule, f"cookie name {c}")
                    break
        if rule.get("js") in globs:
            hit(rule, f"JavaScript global {rule['js']}")
        if "html" in rule and html:
            m = re.search(rule["html"], html[:1_500_000], re.I)
            if m:
                hit(rule, f"page markup ({m.group(0)[:40]!r})")
        if "url" in rule:
            for u in urls:
                if re.search(rule["url"], u, re.I):
                    hit(rule, f"loads {u[:100]}")
                    break
    meta = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']{1,80})', html or "", re.I)
    if meta:
        found.setdefault("generator:" + meta.group(1), {
            "name": meta.group(1), "category": "Generator (meta tag)",
            "evidence": ["meta generator"]})
    return sorted(found.values(), key=lambda t: (t["category"], t["name"]))


# ------------------------------------------------- endpoints inside JavaScript
_PATH = re.compile(
    r"""["'`](/(?:api|v\d+|graphql|rest|gateway|auth|oauth|user|users|account|accounts|login|
    logout|register|signup|payment|payments|order|orders|cart|checkout|search|admin|internal|
    public|private|service|services|ajax|rpc|ws|batch|batches|course|courses|content|upload|
    download|notification|notifications|config|session|token|verify|otp|profile|me)\b
    [A-Za-z0-9_\-./{}$:?=&%]*)["'`]""".replace("\n", "").replace(" ", ""), re.I)
_ABS = re.compile(r"""["'`](https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[A-Za-z0-9_\-./{}$:?=&%]*)?)["'`]""")


def extract_js_endpoints(text: str, app_host: str, limit: int = 200) -> list[str]:
    """Paths and URLs that look like API routes inside a script. Pattern
    matching only: results are candidates, not confirmed endpoints."""
    found: dict[str, None] = {}
    for m in _PATH.finditer(text[:3_000_000]):
        path = m.group(1).split("?")[0]
        if 2 < len(path) <= 160 and "${" not in path:
            found.setdefault(path, None)
        if len(found) >= limit:
            break
    for m in _ABS.finditer(text[:3_000_000]):
        url = m.group(1)
        host = urlsplit(url).netloc.lower()
        if not host or "." not in host or host.endswith((".w3.org", ".schema.org")):
            continue
        vendor = vendor_of(host)
        looks_api = re.search(r"/api|/v\d+(/|$)|graphql|/rest/|/auth", url, re.I)
        if (in_family(host, app_host) and urlsplit(url).path not in ("", "/")
                and not urlsplit(url).path.lower().endswith(STATIC_SUFFIXES)) \
                or (looks_api and not (vendor and vendor[1] in ("tracker", "cdn"))):
            found.setdefault(url.split("?")[0][:200], None)
        if len(found) >= limit * 2:
            break
    return list(found)


# -------------------------------------------------------------- DNS and TLS
def _dig(args: list[str]) -> list[str]:
    try:
        out = subprocess.run(["dig", "+short", "+time=2", "+tries=1", *args],
                             capture_output=True, text=True, timeout=8).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip().rstrip(".") for line in out.splitlines() if line.strip()]


def lookup_host(host: str) -> dict:
    """DNS and TLS facts about one host. Never raises."""
    info = {"host": host, "ips": [], "cnames": [], "ptr": [], "tls": None}
    ips = [r for r in _dig([host, "A"]) if re.fullmatch(r"[\d.]+", r)]
    cnames = [r for r in _dig([host, "CNAME"])]
    if not ips:
        try:
            ips = sorted({a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET)})
        except OSError:
            ips = []
    info["ips"], info["cnames"] = ips[:6], cnames[:4]
    for ip in ips[:2]:
        info["ptr"] += _dig(["-x", ip])[:1]
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                subject = dict(x[0] for x in cert.get("subject", ()))
                info["tls"] = {
                    "version": tls.version(),
                    "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
                    "subject": subject.get("commonName", ""),
                    "sans": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:25],
                    "not_after": cert.get("notAfter", ""),
                }
    except (OSError, ssl.SSLError, ValueError):
        pass
    return info


def hosting_hint(info: dict) -> str:
    """Best-effort provider name from CNAME / reverse DNS text."""
    text = " ".join(info.get("cnames", []) + info.get("ptr", [])).lower()
    for needle, name in (("cloudfront", "AWS CloudFront"), ("amazonaws", "AWS"),
                         ("googleusercontent", "Google Cloud"), ("run.app", "Google Cloud Run"),
                         ("azure", "Microsoft Azure"), ("akamai", "Akamai"),
                         ("fastly", "Fastly"), ("cloudflare", "Cloudflare"),
                         ("vercel", "Vercel"), ("netlify", "Netlify"),
                         ("herokuapp", "Heroku"), ("digitalocean", "DigitalOcean"),
                         ("linode", "Linode"), ("ovh", "OVH")):
        if needle in text:
            return name
    return ""


# ---------------------------------------------------- safe interaction rules
UNSAFE_CLICK = re.compile(
    r"delete|remove|pay\b|payment|buy|purchase|checkout|enrol|subscribe|log ?out|sign ?out|"
    r"confirm|submit|cancel|unsubscribe|send|verify|place order|book|apply|donate|"
    r"deactivate|terminate|revoke|reset|transfer|withdraw|download", re.I)
UNSAFE_FORM = re.compile(
    r"login|log-in|signin|sign-in|password|otp|verify|payment|pay|checkout|card|delete|"
    r"remove|unsubscribe|logout|reset|auth|token|upload", re.I)

DUMMY_VALUES = {
    "email": "vapt.scoper.test@example.com", "tel": "9000000000", "number": "1",
    "url": "https://example.com", "date": "2000-01-01", "search": "test",
    "text": "VAPT Scoper Test", "textarea": "Automated test from vapt-scoper. Please ignore.",
}


def dummy_value(field_type: str, name: str) -> str:
    n = name.lower()
    if field_type == "text":
        if "mail" in n:
            return DUMMY_VALUES["email"]
        if "phone" in n or "mobile" in n or n.endswith("tel"):
            return DUMMY_VALUES["tel"]
        if "name" in n:
            return "VAPT Scoper Test"
        if "pin" in n or "zip" in n or "postal" in n:
            return "110001"
    return DUMMY_VALUES.get(field_type, DUMMY_VALUES["text"])


def route_signature(path: str) -> tuple:
    """Pages that share a signature are the same kind of page (for example
    /acca/batches and /bcom/batches), so only a few need interaction."""
    segs = [s for s in path.split("/") if s]
    if len(segs) <= 1:
        return ("top",)
    last = segs[-1]
    slug_like = (re.search(r"\d", last) or last.count("-") >= 2 or len(last) > 20
                 or last != last.lower())
    return (len(segs), "*" if slug_like else last)
