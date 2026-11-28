#!/usr/bin/env python3
"""LastMile Audit scanner - the last-mile security check for AI-built apps.

Zero dependencies (Python 3.9+ standard library). Reads the target project and
writes results only to its output directory (default: <project>/.lastmile).
Never modifies source files, never prints secret values, and never contacts the
network unless --allow-network is given (for optional external scanners).

Commands:
  detect <project>   Profile the stack and list the audit modules that apply.
  scan   <project>   Run built-in checks (+ installed external tools) and write
                     findings.json, findings.sarif and baseline.json.
  verify <project>   Re-scan and compare with the baseline: fixed / open / new.
  show <file>        Print a file with every secret-like value redacted.
  grep <regex> <dir> Search files; matching lines are printed redacted.
"""
import argparse
import base64
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.2.0"
SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

SKIP_DIRS = {
    ".git", "node_modules", ".next", ".nuxt", ".svelte-kit", "dist", "build", "out",
    "coverage", ".venv", "venv", "env", "__pycache__", ".dart_tool", ".gradle", "Pods",
    "vendor", ".turbo", ".cache", ".parcel-cache", ".expo", ".firebase", ".lastmile",
    "target", ".idea", ".vscode", "bower_components", ".terraform", "DerivedData",
}
SKIP_FILES = {
    "LASTMILE-REPORT.md",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "composer.lock",
    "poetry.lock", "Pipfile.lock", "pubspec.lock", "Cargo.lock", "Gemfile.lock", "go.sum",
}
CODE_EXT = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html",
    ".py", ".dart", ".kt", ".java", ".swift", ".go", ".rb", ".php", ".cs",
}
CONFIG_EXT = {
    ".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg", ".conf", ".properties",
    ".xml", ".gradle", ".plist", ".sh", ".ps1", ".tf", ".txt", ".md", ".pem", ".key", ".tfvars",
}
RULES_EXT = {".rules"}
SQL_EXT = {".sql"}
MAX_FILE_BYTES = 1_000_000
CLIENT_EXT = {".jsx", ".tsx", ".vue", ".svelte", ".astro", ".html", ".dart", ".swift", ".kt"}
SERVER_HINTS = (
    "/server/", "/api/", "/functions/", "/backend/", "/routes/", "/controllers/",
    "/middleware", "/supabase/functions/", "/netlify/functions/", "/lambda/", "/worker",
)
CLIENT_HINTS = (
    "/components/", "/pages/", "/app/", "/src/", "/public/", "/client/", "/frontend/",
    "/web/", "/lib/", "/screens/", "/views/", "/hooks/", "/static/",
)
TEST_HINTS = ("/test/", "/tests/", "/__tests__/", "/spec/", "/e2e/", "/fixtures/", "/mocks/")


# --------------------------------------------------------------------------- rules
def R(rid, sev, module, title, pattern, scope="code", fix="", flags=re.I,
      requires=None, absent=None, confidence="suspected", secret_group=None, project_absent=False):
    return {
        "id": rid, "severity": sev, "module": module, "title": title,
        "re": re.compile(pattern, flags), "scope": scope, "fix": fix,
        "requires": re.compile(requires, re.I) if requires else None,
        "absent": re.compile(absent, re.I) if absent else None,
        "confidence": confidence, "secret_group": secret_group, "project_absent": project_absent,
    }


REQ = r"(?:req|request|ctx\.request|event)\.(?:body|query|data|params)"

# Secret rules: high-confidence token formats. Scope "text" = every scanned file.
SECRET_RULES = [
    R("LM-SEC-001", "critical", "secrets", "Private key committed",
      r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
      "text", "Remove the key, move it to a secret manager and ask the owner to revoke it.",
      flags=0, confidence="confirmed"),
    R("LM-SEC-002", "critical", "secrets", "Google service-account credentials file",
      r"\"type\"\s*:\s*\"service_account\"", "text",
      "Delete the file from the repo and history, revoke the key in Google Cloud IAM.",
      confidence="confirmed", requires=r"private_key"),
    R("LM-SEC-003", "critical", "secrets", "Stripe live secret/restricted key",
      r"\b((?:sk|rk)_live_[0-9A-Za-z]{16,})", "text",
      "Move to server-side secret storage and roll the key in the Stripe dashboard.",
      flags=0, confidence="confirmed", secret_group=1),
    R("LM-SEC-004", "high", "secrets", "Stripe test secret key",
      r"\b((?:sk|rk)_test_[0-9A-Za-z]{16,})", "text",
      "Keep even test secrets out of source; roll the key.", flags=0,
      confidence="confirmed", secret_group=1),
    R("LM-SEC-005", "critical", "secrets", "Anthropic API key",
      r"\b(sk-ant-[A-Za-z0-9_\-]{20,})", "text",
      "Call the model from your backend only; revoke the key.", flags=0,
      confidence="confirmed", secret_group=1),
    R("LM-SEC-006", "critical", "secrets", "OpenAI API key",
      r"\b(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,})", "text",
      "Call the model from your backend only; revoke the key.", flags=0,
      confidence="likely", secret_group=1),
    R("LM-SEC-007", "critical", "secrets", "AWS access key ID",
      r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", "text",
      "Deactivate the key in IAM and use role-based credentials.", flags=0,
      confidence="likely", secret_group=1),
    R("LM-SEC-008", "critical", "secrets", "GitHub token",
      r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})", "text",
      "Revoke the token in GitHub settings.", flags=0, confidence="confirmed", secret_group=1),
    R("LM-SEC-009", "high", "secrets", "Slack / SendGrid / Twilio / Mailgun token",
      r"\b(xox[baprs]-[A-Za-z0-9\-]{10,}|SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}|SK[0-9a-f]{32}|key-[0-9a-f]{32})\b",
      "text", "Revoke and move to server-side secret storage.", flags=0,
      confidence="likely", secret_group=1),
    R("LM-SEC-011", "info", "secrets", "Google API key (public if it is a Firebase web key)",
      r"\b(AIza[0-9A-Za-z_\-]{35})\b", "text",
      "Firebase web keys are public by design: make sure API restrictions, Security Rules "
      "and App Check protect the project. Any other Google API key must move server-side.",
      flags=0, confidence="likely", secret_group=1),
]

# Generic "NAME = value" secrets (filtered for placeholders and code references).
GENERIC_SECRET_QUOTED = re.compile(
    r"\b([A-Za-z0-9_]*(?:secret|passw(?:or)?d|private_?key|api_?key|access_?token|auth_?token|client_?secret)[A-Za-z0-9_]*)"
    r"[\"']?\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']", re.I)
GENERIC_SECRET_ENV = re.compile(
    r"^\s*(?:export\s+)?([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SERVICE_ROLE)[A-Z0-9_]*)"
    r"\s*[:=]\s*[\"']?([^\s\"'#]{12,})", re.M)
PLACEHOLDER = re.compile(
    r"your|xxx|example|change_?me|placeholder|dummy|sample|<|>|\$\{|\{\{|process\.env|os\.environ|"
    r"import\.meta|getenv|env\(|\*\*\*|todo|replace|insert|redacted|secret_here|fake|test123|^pk_|"
    r"^\.\.\.|0000000", re.I)
CODE_REF = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[\w$\[\]'\"]+)+$|^[A-Za-z_$][\w$]*\(")

JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.(eyJ[A-Za-z0-9_\-]{10,})\.[A-Za-z0-9_\-]{10,}")

PATTERN_RULES = [
    # --- secrets exposure via client bundles
    R("LM-SEC-012", "high", "secrets", "Secret exposed to the browser through a public env prefix",
      r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY)_[A-Z0-9_]*"
      r"(?:SECRET|SERVICE_ROLE|PRIVATE|OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|DEEPSEEK|"
      r"STRIPE_SK|STRIPE_SECRET|ADMIN_KEY|DATABASE_URL|DB_PASS|JWT_SECRET|RESEND|SENDGRID|TWILIO_AUTH)[A-Z0-9_]*)",
      "text", "Public env prefixes are inlined into the client bundle. Rename without the prefix "
      "and use it only in server code / functions.", flags=0, confidence="likely"),
    # --- AI agent / LLM
    R("LM-AI-001", "high", "ai", "LLM SDK explicitly allowed in the browser",
      r"dangerouslyAllowBrowser\s*:\s*true", "code",
      "Move model calls to a backend route that authenticates the user and rate-limits.",
      confidence="confirmed"),
    R("LM-AI-002", "high", "ai", "LLM provider API called directly from client code",
      r"(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|"
      r"api\.groq\.com|api\.mistral\.ai|api\.deepseek\.com|openrouter\.ai/api)", "client",
      "The API key ships with the app. Proxy the call through your backend.", confidence="likely"),
    R("LM-AI-003", "medium", "ai", "User input interpolated into a system prompt",
      r"role\s*:\s*[\"']system[\"']\s*,\s*content\s*:\s*`[^`]*\$\{", "code",
      "Keep system instructions static; pass user content as a separate user message "
      "and enforce authorization outside the prompt."),
    R("LM-AI-005", "high", "ai", "Model output executed or rendered as code/HTML",
      r"(eval|new\s+Function|exec)\s*\(\s*[^)]*(completion|response|output|message)\.(?:choices|content|text)",
      "code", "Never execute model output; validate it against a schema and an allowlist."),
    # --- business logic
    R("LM-BIZ-001", "high", "business-logic", "Price/amount taken from the client request",
      REQ + r"\??\.(price|amount|total|subtotal|unit_?price|unit_amount|cost|discount|fee|tax)\b",
      "server", "Look the price up server-side from a trusted product record; ignore client totals."),
    R("LM-BIZ-002", "high", "business-logic", "Payment/plan/credit state taken from the client",
      REQ + r"\??\.(paid|is_?paid|payment_?status|plan|tier|credits|balance|is_?premium|subscription|points|wallet)\b",
      "server", "Only verified payment-provider webhooks may change payment or entitlement state."),
    R("LM-BIZ-003", "high", "business-logic", "Stripe webhook without signature verification",
      r"(webhook)", "server",
      "Verify with stripe.webhooks.constructEvent(rawBody, sig, endpointSecret) and dedupe event.id.",
      requires=r"stripe", absent=r"constructEvent|verifyHeader|constructEventAsync", confidence="likely",
      project_absent=True),
    R("LM-BIZ-004", "medium", "business-logic", "Webhook handler without visible signature/HMAC check",
      r"[\"'`/](?:api/)?webhooks?[\"'`/]", "server",
      "Verify the provider signature (HMAC) and reject replays before trusting the payload.",
      absent=r"signature|hmac|verify|constructEvent|x-hub-signature|svix|timingSafeEqual|stripe"),
    # --- access control
    R("LM-AC-001", "high", "access-control", "Mass assignment: whole request body written to the database",
      r"(\.\.\.\s*" + REQ + r"\b|\.(update|set|create|insert|insertOne|updateOne|findByIdAndUpdate|upsert|add|save)"
      r"\(\s*(?:[^,()]+,\s*)?" + REQ + r"\s*[,)])", "server",
      "Whitelist allowed fields; never let the client set role, ownerId, tenantId, plan or status."),
    R("LM-AC-002", "high", "access-control", "Role/permission field taken from the client request",
      REQ + r"\??\.(role|roles|is_?admin|admin|permissions?|owner_?id|tenant_?id|org_?id|school_?id|user_?id)\b",
      "server", "Derive identity, role and tenant from the verified session/token, not the request body.",
      confidence="suspected"),
    R("LM-AC-003", "high", "access-control", "Authorization decided from client-side storage",
      r"(localStorage|sessionStorage|AsyncStorage|SharedPreferences|prefs)\.?(?:getItem|get\w*)?\(\s*[\"'](is_?admin|role|admin|is_?premium|plan|is_?pro|permissions?)[\"']",
      "code", "Client storage is user-editable. Enforce roles on the server / in Security Rules."),
    R("LM-AC-004", "critical", "access-control", "JWT accepted with the 'none' algorithm",
      r"algorithms\s*:\s*\[[^\]]*[\"']none[\"']", "code", "Pin the expected algorithm.",
      confidence="confirmed"),
    R("LM-AC-005", "high", "access-control", "JWT decoded without verification",
      r"\bjwt\.decode\s*\(|jwt_decode\s*\(|jwtDecode\s*\(", "server",
      "Use jwt.verify / verifyIdToken on the server before trusting claims."),
    R("LM-AC-006", "medium", "access-control", "Token expiry ignored",
      r"ignoreExpiration\s*:\s*true|verify_exp[\"']?\s*:\s*False", "code", "Enforce expiry."),
    R("LM-AC-007", "high", "access-control", "CORS allows any origin together with credentials",
      r"credentials\s*:\s*true", "server", "Use an explicit origin allowlist when credentials are enabled.",
      requires=r"origin\s*:\s*(?:[\"']\*[\"']|true\b)"),
    # --- input / injection
    R("LM-INJ-001", "high", "input-data", "SQL built from strings / template literals",
      r"(\b(query|execute|exec|raw|prepare|unsafe|\$queryRawUnsafe|executeRaw)\s*\(\s*(`[^`]*\b(select|insert|update|delete)\b[^`]*\$\{|"
      r"[\"'][^\"']*\b(select|insert|update|delete)\b[^\"']*[\"']\s*\+|f[\"'][^\"']*\b(select|insert|update|delete)\b[^\"']*\{))",
      "code", "Use parameterized queries / ORM bindings; allowlist dynamic identifiers."),
    R("LM-INJ-002", "medium", "input-data", "Raw HTML injection sink",
      r"dangerouslySetInnerHTML|\.(?:inner|outer)HTML\s*=(?!=)(?!\s*([\x22\x27])[^\x22\x27$\n]*\1\s*(?:[;,)}]|\n|$))|insertAdjacentHTML\s*\(|\bv-html\s*=|document\.write\s*\(|\{@html\s|bypassSecurityTrust",  # lastmile-ignore: LM-INJ-002 rule pattern, not an HTML sink
      "code", "Render text, or sanitize with a vetted sanitizer (e.g. DOMPurify) before inserting HTML."),
    R("LM-INJ-003", "high", "input-data", "Dynamic code / shell execution",
      r"\beval\s*\(|new\s+Function\s*\(|child_process[^\n]*\bexec(Sync)?\s*\(|\bexecSync\s*\(\s*`[^`]*\$\{|"
      r"os\.system\s*\(|subprocess\.[a-z_]+\([^)]*shell\s*=\s*True",
      "code", "Avoid eval/shell; use argument arrays and allowlists."),
    R("LM-INJ-004", "high", "input-data", "NoSQL query built directly from the request",
      r"\.(find|findOne|findOneAndUpdate|deleteMany|updateMany|where|aggregate)\s*\(\s*" + REQ + r"\s*\)",
      "server", "Validate types (reject objects like {$gt: ''}) and build filters explicitly."),
    R("LM-INJ-005", "medium", "input-data", "Server fetches a URL supplied by the user (SSRF)",
      r"\b(fetch|axios(?:\.(?:get|post))?|got|request|http\.get|requests\.get|urlopen)\s*\(\s*" + REQ + r"\.",
      "server", "Allowlist hosts/schemes and block private IP ranges."),
    R("LM-INJ-006", "medium", "input-data", "File path built from user input (path traversal)",
      r"(readFile|createReadStream|sendFile|open|unlink|writeFile)\w*\s*\([^)]*" + REQ, "server",
      "Resolve against a fixed base directory and reject '..' / absolute paths."),
    # --- config / platform
    R("LM-CFG-001", "high", "input-data", "TLS certificate verification disabled",
      r"NODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[=:]\s*[\"']?0|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|"
      r"badCertificateCallback\s*=.*true|InsecureSkipVerify\s*:\s*true", "code",
      "Keep certificate verification on.", confidence="likely"),
    R("LM-CFG-002", "medium", "input-data", "Debug mode enabled",
      r"app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True\b|android:debuggable\s*=\s*\"true\"",
      "any", "Disable debug in release builds.", flags=0),
    R("LM-CFG-003", "low", "input-data", "Cleartext HTTP traffic allowed (mobile)",
      r"usesCleartextTraffic\s*=\s*\"true\"|NSAllowsArbitraryLoads</key>\s*<true", "any",
      "Allow only HTTPS, or scope exceptions to specific domains."),
    # --- firebase functions
    R("LM-FB-005", "high", "firebase", "Callable Cloud Function without an auth check",
      r"\bonCall\s*\(\s*(?:\{[^{}]*\}\s*,\s*)?(?:async\s+)?(?:\([^)]*\)\s*=>|function\b|\w+\s*=>)", "server",
      "Reject when request.auth (v2) / context.auth (v1) is missing, then check role/tenant membership.",
      absent=r"(context|request|req)\.auth\b|auth\s*==\s*null|!auth\b|requireAuth|assertAuth|verifyIdToken"),
    R("LM-FB-006", "medium", "firebase", "HTTP Cloud Function using Admin SDK without token verification",
      r"\bonRequest\s*\(", "server",
      "Verify the Firebase ID token (admin.auth().verifyIdToken) before privileged work; Admin SDK bypasses Rules.",
      requires=r"firebase-admin|admin\.firestore|getFirestore", absent=r"verifyIdToken|webhook|constructEvent|signature"),
]

FIRESTORE_RULES = [
    R("LM-FB-001", "critical", "firebase", "Security Rules let anyone write",
      r"allow\s+[a-z,\s]*(write|create|update|delete)[a-z,\s]*(:\s*if\s+true\s*;|\s*;)", "rules",
      "Default-deny, then grant per collection using request.auth and ownership/membership checks."),
    R("LM-FB-008", "medium", "firebase", "Public read rule: confirm the data is meant to be public",
      r"allow\s+(read|get|list)(\s*,\s*(read|get|list))*\s*(:\s*if\s+true\s*)?;", "rules",
      "Fine for public catalogs; otherwise require auth and ownership/membership."),
    R("LM-FB-002", "high", "firebase", "Test-mode Security Rules with an expiry date",
      r"request\.time\s*<\s*timestamp\.date\s*\(", "rules",
      "Replace test-mode rules with real per-collection rules before launch."),
    R("LM-FB-003", "high", "firebase", "Any signed-in user can modify",
      r"allow\s+[a-z,\s]*(write|update|delete)[a-z,\s]*:\s*if\s+request\.auth(\.uid)?\s*!=\s*null\s*;",
      "rules", "Check ownership/tenant membership and validate fields (role, tenantId immutable)."),
    R("LM-FB-009", "medium", "firebase", "Any signed-in user can create, with no field validation",
      r"allow\s+create\s*:\s*if\s+request\.auth(\.uid)?\s*!=\s*null\s*;", "rules",
      "Require request.resource.data.userId == request.auth.uid and validate fields/types."),
    R("LM-FB-004", "high", "firebase", "Catch-all match grants access to every document",
      r"match\s+/\{[a-zA-Z]+=\*\*\}\s*\{\s*allow\s+[a-z,\s]+:\s*if\s+(?!false)", "rules",
      "Remove the recursive wildcard allow; overlapping allows OR together."),
    R("LM-FB-007", "critical", "firebase", "Realtime Database rules open to everyone",
      r"\"\.(read|write)\"\s*:\s*(true|\"true\")", "rtdb",
      "Require auth and per-path conditions."),
]


# --------------------------------------------------------------------------- helpers
def sha(*parts):
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


def redact(value):
    value = value.strip()
    return (value[:4] + "…[REDACTED]") if len(value) > 4 else "[REDACTED]"


def is_test_path(p):
    lp = "/" + p.lower()
    return any(h in lp for h in TEST_HINTS) or re.search(r"\.(test|spec)\.[a-z]+$", lp) is not None


def is_client_file(rel, text):
    p = "/" + rel.lower()
    ext = Path(rel).suffix.lower()
    if any(h in p for h in SERVER_HINTS) or "'use server'" in text or '"use server"' in text:
        return False
    if ext in CLIENT_EXT or "'use client'" in text or '"use client"' in text:
        return True
    return any(h in p for h in CLIENT_HINTS) and not re.search(
        r"express\(\)|fastify\(|createServer\(|onRequest|onCall|NextResponse|export\s+(async\s+)?function\s+(GET|POST)", text)


def load_ignore(root):
    """Glob patterns from <project>/.lastmileignore (one per line, # comments). Excluded paths are reported."""
    try:
        lines = (root / ".lastmileignore").read_text("utf-8").splitlines()
    except OSError:
        return []
    return [l.strip().rstrip("/") for l in lines if l.strip() and not l.strip().startswith("#")]


def ignored(rel, patterns):
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p + "/*") or rel.startswith(p + "/") for p in patterns)


def iter_files(root, patterns=None):
    patterns = patterns if patterns is not None else load_ignore(root)
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")
                       and not ignored((d if rel_dir == "." else rel_dir + "/" + d), patterns)]
        for name in filenames:
            if name in SKIP_FILES or name.endswith((".min.js", ".map", ".snap")):
                continue
            full = Path(dirpath) / name
            if ignored(full.relative_to(root).as_posix(), patterns):
                continue
            ext = full.suffix.lower()
            is_env = name.startswith(".env") or name in {"Dockerfile", ".npmrc", ".pypirc", "credentials"}
            if not (is_env or ext in CODE_EXT | CONFIG_EXT | RULES_EXT | SQL_EXT):
                continue
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                data = full.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:4096]:
                continue
            yield full.relative_to(root).as_posix(), data.decode("utf-8", "replace")


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def line_text(text, lineno):
    lines = text.splitlines()
    return lines[lineno - 1] if 0 < lineno <= len(lines) else ""


def suppressed(text, lineno, rid):
    for ln in (lineno, lineno - 1):
        lt = line_text(text, ln)
        m = re.search(r"lastmile-ignore\s*:?\s*([A-Z0-9\-, ]*)", lt)
        if m and (not m.group(1).strip() or rid in m.group(1)):
            return True
    return False


# --------------------------------------------------------------------------- detect
AI_DEPS = ("openai", "@anthropic-ai/sdk", "anthropic", "@google/generative-ai", "@google/genai",
           "google-generativeai", "langchain", "@langchain/", "ai", "@ai-sdk/", "groq-sdk", "ollama",
           "llamaindex", "mistralai", "cohere", "google_generative_ai", "dart_openai", "firebase_vertexai",
           "@genkit-ai/", "genkit")
PAY_DEPS = ("stripe", "@stripe/", "paypal", "@paypal/", "braintree", "razorpay", "paddle", "lemonsqueezy",
            "flutter_stripe", "in_app_purchase", "react-native-iap", "revenuecat", "purchases_flutter", "moyasar", "tap-payments")
RATE_LIMIT_HINT = re.compile(r"rate.?limit|ratelimit|rateLimiter|throttle|slowapi|limiter|@upstash/ratelimit|express-slow-down", re.I)


def read_json(p):
    try:
        return json.loads(p.read_text("utf-8"))
    except (OSError, ValueError):
        return {}


def detect(root):
    deps, stacks, signals, package_dirs = set(), set(), [], []
    pats = load_ignore(root)

    def keep(paths):
        return [p for p in paths if not set(p.relative_to(root).parts) & SKIP_DIRS
                and not ignored(p.relative_to(root).as_posix(), pats)]
    for pkg in keep(list(root.glob("package.json")) + list(root.glob("*/package.json")) + list(root.glob("*/*/package.json"))):
        package_dirs.append(pkg.parent.relative_to(root).as_posix())
        j = read_json(pkg)
        for k in ("dependencies", "devDependencies", "peerDependencies"):
            deps.update((j.get(k) or {}).keys())
        stacks.add("javascript")
    for name in ("requirements.txt", "pyproject.toml", "Pipfile"):
        for p in keep(list(root.glob(name)) + list(root.glob("*/" + name))):
            stacks.add("python")
            deps.update(re.findall(r"^\s*\"?([A-Za-z0-9_\-\.]+)", p.read_text("utf-8", "replace"), re.M))
    for p in keep(list(root.glob("pubspec.yaml")) + list(root.glob("*/pubspec.yaml"))):
        stacks.add("flutter")
        deps.update(re.findall(r"^\s{2}([a-z0-9_]+)\s*:", p.read_text("utf-8", "replace"), re.M))
    if keep(list(root.glob("**/AndroidManifest.xml")))[:1]:
        stacks.add("android")
    if (root / "ios").is_dir() or list(root.glob("*.xcodeproj"))[:1]:
        stacks.add("ios")
    lower = {d.lower() for d in deps}
    frameworks = sorted(f for f in ("next", "react", "vue", "nuxt", "svelte", "@sveltejs/kit", "astro", "express",
                                    "fastify", "@nestjs/core", "hono", "django", "flask", "fastapi", "react-native", "expo")
                        if f in lower)

    def has(prefixes):
        return sorted(d for d in lower if any(d == p or (p.endswith("/") and d.startswith(p)) for p in prefixes))

    firebase = bool((root / "firebase.json").exists() or keep(list(root.glob("**/firestore.rules")))[:1]
                    or has(("firebase", "firebase-admin", "firebase-functions", "firebase_core", "cloud_firestore")))
    supabase = bool((root / "supabase").is_dir() or has(("@supabase/supabase-js", "supabase", "supabase_flutter", "@supabase/ssr")))
    ai = has(AI_DEPS)
    pay = has(PAY_DEPS)
    git = (root / ".git").exists()
    tests = bool(list(root.glob("**/*.test.*"))[:1] or list(root.glob("**/*_test.*"))[:1]
                 or (root / "test").is_dir() or (root / "tests").is_dir() or list(root.glob("**/__tests__"))[:1])
    modules = ["access-control", "secrets-supply-chain", "input-data"]
    commerce_words = False
    if not pay:
        for rel, text in iter_files(root):
            if Path(rel).suffix in CODE_EXT and re.search(r"\b(coupon|checkout|cart|subscription|invoice|wallet|credits)\b", text, re.I):
                commerce_words = True
                signals.append("commerce keywords in " + rel)
                break
    if pay or commerce_words:
        modules.append("business-logic")
    if ai:
        modules.append("ai-agent")
    if firebase:
        modules.append("firebase")
    if supabase:
        modules.append("supabase")
    return {
        "stacks": sorted(stacks), "frameworks": frameworks, "firebase": firebase, "supabase": supabase,
        "ai_sdks": ai, "payments": pay, "git": git, "has_tests": tests,
        "modules": modules, "signals": signals[:10], "package_dirs": sorted(package_dirs),
    }


# --------------------------------------------------------------------------- scan
TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=]{24,}")


def sanitize(text):
    """Redact every secret-like value from a string that will be written to any output."""
    for rule in SECRET_RULES:
        if rule["secret_group"]:
            text = rule["re"].sub(lambda m: m.group(0).replace(m.group(rule["secret_group"]), redact(m.group(rule["secret_group"]))), text)
    text = JWT.sub(lambda m: redact(m.group(0)), text)
    for pat in (GENERIC_SECRET_QUOTED, GENERIC_SECRET_ENV):
        text = pat.sub(lambda m: m.group(0).replace(m.group(2), redact(m.group(2))) if "REDACTED" not in m.group(2) else m.group(0), text)
    text = re.sub(r"(?i)\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS(?:WORD)?|CREDENTIALS?|DSN|DATABASE_URL)[A-Z0-9_]*\s*[:=]\s*[\"']?)([^\s\"'#,;]{8,})",
                  lambda m: m.group(1) + (m.group(2) if "REDACTED" in m.group(2) or CODE_REF.match(m.group(2)) or PLACEHOLDER.search(m.group(2)) else redact(m.group(2))), text)

    def tok(m):
        v = m.group(0)
        classes = sum(bool(re.search(c, v)) for c in (r"[a-z]", r"[A-Z]", r"\d"))
        return redact(v) if classes == 3 or re.fullmatch(r"[0-9a-f]{32,}", v) else v
    return TOKENISH.sub(tok, text)


def make_finding(rule, rel, lineno, evidence, fp, extra=None):
    f = {
        "rule": rule["id"], "severity": rule["severity"], "module": rule["module"], "title": rule["title"],
        "confidence": rule["confidence"], "file": rel, "line": lineno, "evidence": sanitize(evidence)[:200],
        "fix": rule["fix"], "fingerprint": fp, "status": "open",
    }
    if extra:
        f.update(extra)
    return f


def scan_secrets_in(text, rel, findings, seen, origin="worktree"):
    for rule in SECRET_RULES:
        if rule["requires"] and not rule["requires"].search(text):
            continue
        if rule["id"] == "LM-SEC-002" and not rel.lower().endswith(".json"):
            continue
        for m in rule["re"].finditer(text):
            value = m.group(rule["secret_group"]) if rule["secret_group"] else m.group(0)
            fp = sha(rule["id"], value)
            if fp in seen:
                continue
            seen.add(fp)
            ln = line_of(text, m.start())
            ev = line_text(text, ln).replace(value, redact(value)).strip() if rule["secret_group"] else rule["title"]
            if rule["id"] == "LM-SEC-002":
                ev = '"type": "service_account" (+ private_key)'
            f = make_finding(rule, rel, ln, ev, fp, {"origin": origin})
            if origin == "worktree" and suppressed(text, ln, rule["id"]):
                f["status"] = "suppressed"
            findings.append(f)
    for m in JWT.finditer(text):
        try:
            payload = json.loads(base64.urlsafe_b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)))
        except (ValueError, TypeError):
            continue
        if isinstance(payload, dict) and payload.get("role") == "service_role":
            fp = sha("LM-SEC-010", m.group(0))
            if fp in seen:
                continue
            seen.add(fp)
            rule = {"id": "LM-SEC-010", "severity": "critical", "module": "secrets",
                    "title": "Supabase service_role key (bypasses Row Level Security)", "confidence": "confirmed",
                    "fix": "Never ship the service_role key; use it only in trusted server code and rotate it."}
            ln = line_of(text, m.start())
            findings.append(make_finding(rule, rel, ln, line_text(text, ln).replace(m.group(0), redact(m.group(0))).strip(),
                                         fp, {"origin": origin}))


def scan_generic_secrets(text, rel, findings, seen):
    ext = Path(rel).suffix.lower()
    name = Path(rel).name
    is_env_like = name.startswith(".env") or ext in {".env", ".properties", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml"}
    patterns = [GENERIC_SECRET_QUOTED] + ([GENERIC_SECRET_ENV] if is_env_like else [])
    is_example = re.search(r"\.(example|sample|template|dist)$|example", name, re.I) is not None
    for pat in patterns:
        for m in pat.finditer(text):
            key, value = m.group(1), m.group(2)
            if (PLACEHOLDER.search(value) or CODE_REF.match(value) or not re.search(r"\d", value)
                    or not re.search(r"[A-Za-z]", value) or len(set(value)) < 6 or is_example):
                continue
            if re.match(r"^(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC)_", key) and "SECRET" not in key.upper():
                continue
            fp = sha("LM-SEC-013", value)
            if fp in seen:
                continue
            seen.add(fp)
            ln = line_of(text, m.start())
            rule = {"id": "LM-SEC-013", "severity": "medium", "module": "secrets",
                    "title": "Hard-coded credential-like value", "confidence": "suspected",
                    "fix": "Move to environment/secret manager; rotate if it is real."}
            f = make_finding(rule, rel, ln, line_text(text, ln).replace(value, redact(value)).strip(), fp)
            if suppressed(text, ln, "LM-SEC-013"):
                f["status"] = "suppressed"
            findings.append(f)


def apply_rule(rule, rel, text, findings, project_text=""):
    if rule["requires"] and not rule["requires"].search(text):
        return
    if rule["absent"] and rule["absent"].search(text):
        return
    if rule.get("project_absent") and rule["absent"].search(project_text):
        return
    hits, lines = 0, set()
    for m in rule["re"].finditer(text):
        ln = line_of(text, m.start())
        if ln in lines:
            continue
        lines.add(ln)
        lt = line_text(text, ln).strip()
        if re.match(r"^\s*(//|#|\*|/\*|<!--)", lt) and rule["scope"] not in ("rules",):
            continue
        f = make_finding(rule, rel, ln, lt, sha(rule["id"], rel, re.sub(r"\s+", "", lt)))
        if suppressed(text, ln, rule["id"]):
            f["status"] = "suppressed"
        findings.append(f)
        hits += 1
        if rule["absent"] or hits >= 20:  # file-level rules report once
            break


def scan_supabase_sql(sql_files, findings):
    created, enabled, dropped = {}, set(), set()
    ident = r"(?:\"?public\"?\.)?\"?(\w+)\"?"
    for rel, text in sql_files:
        for m in re.finditer(r"drop\s+policy\s+(?:if\s+exists\s+)?\"?([^\";]+?)\"?\s+on\s+" + ident, text, re.I):
            dropped.add((m.group(1).strip().lower(), m.group(2).lower()))
    for rel, text in sql_files:
        for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?public\"?\.)?\"?(\w+)\"?", text, re.I):
            created.setdefault(m.group(1).lower(), (rel, line_of(text, m.start()), line_text(text, line_of(text, m.start())).strip()))
        for m in re.finditer(r"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?(?:\"?public\"?\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", text, re.I):
            enabled.add(m.group(1).lower())
        for m in re.finditer(r"create\s+policy\b[^;]*;", text, re.I):
            stmt = m.group(0)
            if not re.search(r"(using|with\s+check)\s*\(\s*true\s*\)", stmt, re.I):
                continue
            pm = re.match(r"create\s+policy\s+\"?([^\"]+?)\"?\s+on\s+" + ident, stmt, re.I)
            if pm and (pm.group(1).strip().lower(), pm.group(2).lower()) in dropped:
                continue
            op = re.search(r"\bfor\s+(select|insert|update|delete|all)\b", stmt, re.I)
            op = op.group(1).lower() if op else "all"
            ln = line_of(text, m.start())
            lt = line_text(text, ln).strip()
            if op == "select":
                rule = {"id": "LM-SB-003", "severity": "medium", "module": "supabase", "confidence": "suspected",
                        "title": "Public read policy (SELECT USING true): confirm the table holds only public data",
                        "fix": "Fine for catalogs/prices; otherwise scope with auth.uid() / tenant membership."}
            else:
                rule = {"id": "LM-SB-002", "severity": "high", "module": "supabase", "confidence": "likely",
                        "title": f"RLS policy lets anyone {op.upper()} every row (USING/WITH CHECK true)",
                        "fix": "Scope the policy with auth.uid() / tenant membership."}
            findings.append(make_finding(rule, rel, ln, lt, sha(rule["id"], rel, lt)))
    for table, (rel, ln, lt) in created.items():
        if table not in enabled:
            rule = {"id": "LM-SB-001", "severity": "high", "module": "supabase", "confidence": "likely",
                    "title": "Table without Row Level Security (readable/writable with the public anon key)",
                    "fix": f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY; then add least-privilege policies."}
            findings.append(make_finding(rule, rel, ln, lt, sha("LM-SB-001", table)))


def scan_history(root, findings, seen, max_commits, patterns=()):
    if not shutil.which("git") or not (root / ".git").exists():
        return "NOT_RUN"
    cmd = ["git", "-C", str(root), "log", "--all", "-p", "--no-color", "--no-ext-diff", "-U0",
           f"--max-count={max_commits}", "--format=commit %h"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    except OSError:
        return "ERROR"
    commit, path, chunk = "", "", []

    def flush():
        if chunk and path and not any(path.endswith(s) for s in SKIP_FILES) and not ignored(path, patterns):
            before = len(findings)
            scan_secrets_in("\n".join(chunk), f"git-history:{commit}:{path}", findings, seen, origin="history")
            for f in findings[before:]:
                f["line"] = 0
                if f["severity"] == "info":
                    findings.remove(f)
    for raw in proc.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\n")
        if line.startswith("commit "):
            flush(); chunk = []; commit = line[7:].strip()
        elif line.startswith("+++ "):
            flush(); chunk = []; path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+") and not line.startswith("+++"):
            chunk.append(line[1:])
    flush()
    proc.wait()
    return "SCAN_OK" if proc.returncode == 0 else "ERROR"


def project_level_checks(root, profile, files, findings):
    rels = {rel for rel, _ in files}
    # .env committed / not ignored
    env_files = [r for r in rels if re.search(r"(^|/)\.env(\.[a-z]+)?$", r) and not re.search(r"example|sample|template", r)]
    tracked = set()
    if profile["git"] and shutil.which("git"):
        try:
            out = subprocess.run(["git", "-C", str(root), "ls-files"], capture_output=True, text=True, timeout=60)
            tracked = set(out.stdout.splitlines())
        except (OSError, subprocess.TimeoutExpired):
            pass
    gi = ""
    try:
        gi = (root / ".gitignore").read_text("utf-8", "replace")
    except OSError:
        pass
    for r in env_files:
        if r in tracked or (not profile["git"] and not re.search(r"^\.env", gi, re.M)):
            rule = {"id": "LM-SEC-014", "severity": "high", "module": "secrets", "confidence": "likely",
                    "title": ".env file committed or not ignored",
                    "fix": "git rm --cached the file, add .env* to .gitignore, rotate the values it contained."}
            findings.append(make_finding(rule, r, 1, "tracked" if r in tracked else "not covered by .gitignore", sha("LM-SEC-014", r)))
    # AI without rate limiting (denial-of-wallet)
    if profile["ai_sdks"]:
        joined = any(RATE_LIMIT_HINT.search(t) for r, t in files if Path(r).suffix in CODE_EXT | {".json"})
        if not joined:
            rule = {"id": "LM-AI-004", "severity": "medium", "module": "ai-agent", "confidence": "suspected",
                    "title": "AI features without any visible rate limiting or quota (denial-of-wallet)",
                    "fix": "Add per-user rate limits, token budgets and max_tokens on every model endpoint."}
            findings.append(make_finding(rule, "(project)", 0, "AI SDKs: " + ", ".join(profile["ai_sdks"][:5]), sha("LM-AI-004")))
    locks = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json")
    for d in profile.get("package_dirs", []):
        chain = [root / d] + [p for p in (root / d).parents if root in p.parents or p == root]
        if any((c / n).exists() for c in chain for n in locks):
            continue
        rel = "package.json" if d == "." else f"{d}/package.json"
        rule = {"id": "LM-SUP-001", "severity": "low", "module": "secrets-supply-chain", "confidence": "confirmed",
                "title": "No lockfile: dependency versions are not pinned",
                "fix": "Commit the package-manager lockfile and install with `npm ci` in CI."}
        findings.append(make_finding(rule, rel, 0, "missing lockfile", sha("LM-SUP-001", d)))
    if not profile["has_tests"]:
        rule = {"id": "LM-QA-001", "severity": "info", "module": "regression", "confidence": "confirmed",
                "title": "No automated tests found: fixes cannot be regression-checked",
                "fix": "Add at least smoke tests for login, core journey and the negative authorization cases."}
        findings.append(make_finding(rule, "(project)", 0, "no test files detected", sha("LM-QA-001")))


EXTERNAL = {
    "gitleaks": {"cmd": ["gitleaks", "dir", ".", "--redact=100", "--no-banner", "--exit-code=10",
                         "--report-format=json", "--report-path={out}"], "finding_code": 10, "network": False},
    "gitleaks-history": {"cmd": ["gitleaks", "git", ".", "--redact=100", "--no-banner", "--exit-code=10",
                                 "--report-format=json", "--report-path={out}"], "finding_code": 10, "network": False,
                         "needs_git": True, "binary": "gitleaks"},
    "semgrep": {"cmd": ["semgrep", "scan", "--config", "p/security-audit", "--config", "p/secrets", "--metrics=off",
                        "--json", "--output={out}", "--error", "."], "finding_code": 1, "network": True},
    "osv-scanner": {"cmd": ["osv-scanner", "scan", "source", "--recursive", "--format=json", "--output={out}", "."],
                    "finding_code": 1, "network": True},
    "npm-audit": {"cmd": ["npm", "audit", "--json", "--omit=dev"], "finding_code": 1, "network": True,
                  "needs": "package-lock.json", "binary": "npm", "stdout": True},
}


def run_external(root, outdir, allow_network):
    results = []
    raw = outdir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    for name, spec in EXTERNAL.items():
        binary = spec.get("binary", spec["cmd"][0])
        out = raw / f"{name}.json"
        res = {"check": name}
        if spec["network"] and not allow_network:
            res.update(state="NOT_RUN", reason="network not authorized (--allow-network)")
        elif not shutil.which(binary):
            res.update(state="NOT_RUN", reason="tool not installed")
        elif spec.get("needs_git") and not (root / ".git").exists():
            res.update(state="NOT_RUN", reason="no git metadata")
        elif spec.get("needs") and not (root / spec["needs"]).exists():
            res.update(state="NOT_RUN", reason=f"{spec['needs']} not found")
        else:
            cmd = [c.replace("{out}", str(out)) for c in spec["cmd"]]
            try:
                p = subprocess.run(cmd, cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=900,
                                   env={**os.environ, "SEMGREP_SEND_METRICS": "off"})
                if spec.get("stdout"):
                    out.write_bytes(p.stdout)
                if out.exists():
                    out.write_text(sanitize(out.read_text("utf-8", "replace")), "utf-8")
                state = {0: "SCAN_OK", spec["finding_code"]: "FINDINGS"}.get(p.returncode, "ERROR")
                res.update(state=state, exit_code=p.returncode, report=out.relative_to(outdir).as_posix())
            except (OSError, subprocess.TimeoutExpired) as exc:
                res.update(state="ERROR", reason=type(exc).__name__)
        results.append(res)
    return results


def gate(findings, checks):
    open_f = [f for f in findings if f["status"] == "open"]
    if any(f["severity"] in ("critical", "high") for f in open_f):
        return "BLOCKED"
    if any(f["severity"] in ("medium", "low") for f in open_f) or any(c["state"] != "SCAN_OK" for c in checks):
        return "REVIEW"
    return "NO_AUTOMATED_BLOCKERS"


def to_sarif(findings):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules, results = {}, []
    for f in findings:
        rules.setdefault(f["rule"], {"id": f["rule"], "name": f["rule"], "shortDescription": {"text": f["title"]},
                                     "help": {"text": f["fix"] or f["title"]},
                                     "properties": {"tags": ["security", f["module"]]}})
        loc = {"physicalLocation": {"artifactLocation": {"uri": f["file"] if not f["file"].startswith("(") else "."}}}
        if f["line"] > 0:
            loc["physicalLocation"]["region"] = {"startLine": f["line"]}
        results.append({"ruleId": f["rule"], "level": level[f["severity"]],
                        "message": {"text": f"{f['title']} [{f['confidence']}]"}, "locations": [loc],
                        "partialFingerprints": {"lastmile/v1": f["fingerprint"]},
                        **({"suppressions": [{"kind": "inSource"}]} if f["status"] == "suppressed" else {})})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "LastMile Audit", "version": VERSION,
                                          "informationUri": "https://github.com/AlaaQuraishi/lastmile-audit",
                                          "rules": list(rules.values())}}, "results": results}]}


def run_scan(root, args):
    profile = detect(root)
    files = list(iter_files(root))
    findings, seen = [], set()
    rules_by_scope = {}
    for r in PATTERN_RULES + FIRESTORE_RULES:
        rules_by_scope.setdefault(r["scope"], []).append(r)
    sql_files = []
    project_code = "\n".join(t for r, t in files if Path(r).suffix.lower() in CODE_EXT and not is_test_path(r))
    for rel, text in files:
        ext = Path(rel).suffix.lower()
        name = Path(rel).name
        scan_secrets_in(text, rel, findings, seen)
        test_file = is_test_path(rel)
        if test_file:
            continue  # tests/fixtures: only high-confidence key formats (above); patterns would be noise
        scan_generic_secrets(text, rel, findings, seen)
        if ext in SQL_EXT:
            sql_files.append((rel, text))
        scopes = ["any"] if ext == ".md" else ["text", "any"]
        if ext in RULES_EXT or name.endswith(".rules"):
            scopes.append("rules")
        if name in ("database.rules.json",) or re.search(r"rules.*\.json$", name):
            scopes.append("rtdb")
        if ext in CODE_EXT and not test_file:
            scopes.append("code")
            scopes.append("client" if is_client_file(rel, text) else "server")
        for sc in scopes:
            for rule in rules_by_scope.get(sc, []):
                apply_rule(rule, rel, text, findings, project_code)
    if profile["supabase"]:
        scan_supabase_sql(sql_files, findings)
    project_level_checks(root, profile, files, findings)
    checks = [{"check": "builtin-rules", "state": "SCAN_OK", "files_scanned": len(files)}]
    if load_ignore(root):
        checks[0]["excluded_by_lastmileignore"] = load_ignore(root)
    if args.no_history:
        checks.append({"check": "builtin-git-history", "state": "NOT_RUN", "reason": "--no-history"})
    else:
        checks.append({"check": "builtin-git-history", "state": scan_history(root, findings, seen, args.max_commits, load_ignore(root))})
        if checks[-1]["state"] == "NOT_RUN":
            checks[-1]["reason"] = "no git metadata"
    outdir = Path(args.out).resolve() if args.out else root / ".lastmile"
    outdir.mkdir(parents=True, exist_ok=True)
    if not args.builtin_only:
        checks += run_external(root, outdir, args.allow_network)
    findings.sort(key=lambda f: (SEV_RANK[f["severity"]], f["module"], f["file"], f["line"]))
    for i, f in enumerate(findings, 1):
        f["id"] = f"F{i:03d}"
    return profile, findings, checks, outdir


def summary(findings):
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        if f["status"] == "open":
            counts[f["severity"]] += 1
    counts["suppressed"] = sum(f["status"] == "suppressed" for f in findings)
    return counts


def write_outputs(root, outdir, profile, findings, checks, extra=None):
    doc = {
        "tool": "lastmile-audit", "version": VERSION,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "project": root.name, "commit": git_head(root), "profile": profile,
        "scanner_gate": gate(findings, checks), "release_status": "NOT_ASSESSED",
        "summary": summary(findings), "checks": checks, "findings": findings,
        "note": "Automated signals only. Suspected findings need source confirmation. "
                "A clean scan is not release approval.",
    }
    if extra:
        doc.update(extra)
    (outdir / "findings.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False), "utf-8")
    (outdir / "findings.sarif").write_text(json.dumps(to_sarif(findings), indent=2), "utf-8")
    gi = outdir / ".gitignore"
    if not gi.exists():
        gi.write_text("*\n", "utf-8")
    return doc


def git_head(root):
    if not shutil.which("git") or not (root / ".git").exists():
        return None
    try:
        p = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=20)
        return p.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def print_human(doc, outdir, stream=sys.stdout):
    s = doc["summary"]
    w = stream.write
    w(f"LastMile Audit {VERSION} — {doc['project']} @ {doc.get('commit') or 'no-git'}\n")
    p = doc["profile"]
    w(f"Stack: {', '.join(p['stacks'] + p['frameworks']) or 'unknown'} | modules: {', '.join(p['modules'])}\n")
    w(f"Scanner gate: {doc['scanner_gate']}  (critical {s['critical']}, high {s['high']}, medium {s['medium']}, "
      f"low {s['low']}, info {s['info']}, suppressed {s['suppressed']})\n\n")
    for f in doc["findings"]:
        if f["status"] != "open":
            continue
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        w(f"  {f['id']} {f['severity'].upper():8} {f['rule']:11} {loc}\n")
        w(f"       {f['title']} [{f['confidence']}]\n")
    w("\nChecks:\n")
    for c in doc["checks"]:
        w(f"  {c['check']:20} {c['state']}" + (f" ({c['reason']})" if c.get("reason") else "") + "\n")
        if c.get("excluded_by_lastmileignore"):
            w(f"  {'':20} excluded by .lastmileignore: {', '.join(c['excluded_by_lastmileignore'])}\n")
    if "verify" in doc:
        v = doc["verify"]
        w(f"\nVerify vs baseline: fixed {len(v['fixed'])}, still open {len(v['still_open'])}, new {len(v['new'])}\n")
        for f in v["new"]:
            w(f"  NEW {f['severity'].upper():8} {f['rule']} {f['file']}:{f['line']}\n")
    w(f"\nReports: {outdir / 'findings.json'} , {outdir / 'findings.sarif'}\n")


def fail_code(findings, fail_on):
    if fail_on == "none":
        return 0
    threshold = SEV_RANK[fail_on]
    return 1 if any(f["status"] == "open" and SEV_RANK[f["severity"]] <= threshold for f in findings) else 0


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(prog="lastmile", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("detect", help="profile the project")
    d.add_argument("project", type=Path)
    sh = sub.add_parser("show", help="print a file with secrets redacted")
    sh.add_argument("file", type=Path)
    sh.add_argument("--lines", help="range like 10-40")
    gr = sub.add_parser("grep", help="search files, print matching lines redacted")
    gr.add_argument("pattern")
    gr.add_argument("project", type=Path)
    for name in ("scan", "verify"):
        s = sub.add_parser(name, help=f"{name} the project")
        s.add_argument("project", type=Path)
        s.add_argument("--out", help="output directory (default <project>/.lastmile)")
        s.add_argument("--allow-network", action="store_true", help="allow semgrep / osv-scanner / npm audit")
        s.add_argument("--builtin-only", action="store_true", help="skip external tools")
        s.add_argument("--no-history", action="store_true", help="skip git-history secret scan")
        s.add_argument("--max-commits", type=int, default=2000)
        s.add_argument("--fail-on", choices=SEVERITIES[:-1] + ["none"], default="high",
                       help="exit 1 when open findings at/above this severity exist (default: high)")
        s.add_argument("--json", action="store_true", help="print findings.json to stdout")
    args = ap.parse_args(argv)
    if args.cmd == "show":
        try:
            lines = args.file.read_text("utf-8", "replace").splitlines()
        except OSError as exc:
            ap.error(str(exc))
        a, b = 1, len(lines)
        if args.lines:
            a, _, b2 = args.lines.partition("-")
            a, b = int(a), int(b2 or a)
        for n in range(max(a, 1), min(b, len(lines)) + 1):
            print(f"{n:5}  {sanitize(lines[n - 1])}")
        return 0
    if args.cmd == "grep":
        rx = re.compile(args.pattern, re.I)
        root = args.project.resolve()
        files = [(args.project.name, args.project.read_text("utf-8", "replace"))] if args.project.is_file() else iter_files(root)
        for rel, text in files:
            for n, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    print(f"{rel}:{n}: {sanitize(line.strip())[:300]}")
        return 0
    root = args.project.resolve()
    if not root.is_dir():
        ap.error(f"not a directory: {root}")
    if args.cmd == "detect":
        print(json.dumps(detect(root), indent=2))
        return 0
    profile, findings, checks, outdir = run_scan(root, args)
    extra = None
    baseline = outdir / "baseline.json"
    if args.cmd == "verify":
        if not baseline.exists():
            print("No baseline found. Run `scan` first.", file=sys.stderr)
            return 2
        base = json.loads(baseline.read_text("utf-8"))
        base_open = {f["fingerprint"]: f for f in base["findings"] if f["status"] == "open"}
        now_open = {f["fingerprint"]: f for f in findings if f["status"] == "open"}
        moved = {}
        gone = {k for k in base_open if k not in now_open}
        for k, f in now_open.items():
            if k in base_open:
                continue
            for g in list(gone):
                b = base_open[g]
                if b["rule"] == f["rule"] and re.sub(r"\s+", "", b["evidence"]) == re.sub(r"\s+", "", f["evidence"]):
                    moved[k] = g
                    gone.discard(g)
                    break
        extra = {"verify": {
            "baseline_scanned_at": base.get("scanned_at"),
            "fixed": [base_open[k] for k in base_open if k in gone],
            "still_open": [now_open[k] for k in now_open if k in base_open or k in moved],
            "new": [now_open[k] for k in now_open if k not in base_open and k not in moved],
            "newly_suppressed": [f for f in findings if f["status"] == "suppressed" and f["fingerprint"] in base_open],
        }}
    doc = write_outputs(root, outdir, profile, findings, checks, extra)
    if args.cmd == "scan" and not baseline.exists():
        shutil.copyfile(outdir / "findings.json", baseline)
    if args.json:
        print(json.dumps(doc, indent=2, ensure_ascii=False))
    else:
        print_human(doc, outdir)
    return fail_code(findings, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
