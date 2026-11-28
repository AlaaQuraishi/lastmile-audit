"""Per-rule corpus: every rule must catch its true positives (no false negatives)
and stay silent on its look-alike negatives (no false positives).

Secret-shaped values are assembled at run time so the repository itself never
contains strings that secret scanners or GitHub push protection would flag.
"""
import base64
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lastmile", ROOT / "skills/lastmile-audit/scripts/lastmile.py")
lm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lm)

K = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY"   # 32 mixed chars of fake key material
HEX = "0123456789abcdef" * 2


def jwt(role):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256'})}.{enc({'role': role, 'iss': 'supabase'})}.{'sigsigsig1' * 3}"


SB_PKG = {"package.json": '{"dependencies":{"@supabase/supabase-js":"2"}}'}

# (rule, {path: content}, should_flag, label)
CASES = [
    # ---------------- secrets
    ("LM-SEC-001", {"certs/k.pem": "-----BEGIN " + "RSA PRIVATE KEY-----\nMII\n"}, True, "rsa private key"),
    ("LM-SEC-001", {"docs/k.md": "-----BEGIN " + "PUBLIC KEY-----\nMII\n"}, False, "public key is fine"),
    ("LM-SEC-002", {"sa.json": '{"type": "service_account", "private_key": "x"}'}, True, "service account"),
    ("LM-SEC-002", {"sa.json": '{"type": "service_account", "client_email": "x"}'}, False, "no private key"),
    ("LM-SEC-003", {"pay.js": "const k = 'sk_" + "live_" + K + "';"}, True, "stripe live"),
    ("LM-SEC-003", {"pay.js": "const k = 'pk_" + "live_" + K + "';"}, False, "publishable key"),
    ("LM-SEC-004", {"pay.js": "const k = 'sk_" + "test_" + K + "';"}, True, "stripe test"),
    ("LM-SEC-005", {"ai.py": "KEY = 'sk-" + "ant-api03-" + K + "'"}, True, "anthropic"),
    ("LM-SEC-006", {"ai.py": "KEY = 'sk-" + "proj-" + K + K + "'"}, True, "openai project key"),
    ("LM-SEC-006", {"ai.py": "css = 'sk-button-primary'"}, False, "short sk- word"),
    ("LM-SEC-007", {"aws.ini": "aws_access_key_id = AKIA" + "QWERTYUIOPASDFGH"}, True, "aws key id"),
    ("LM-SEC-008", {"ci.sh": "TOKEN=ghp_" + K + "abcd"}, True, "github token"),
    ("LM-SEC-009", {"slack.js": "const t = 'xox" + "b-1234567890-abcdefghij';"}, True, "slack token"),
    ("LM-SEC-010", {".env": "SUPABASE_KEY=" + jwt("service_role")}, True, "service_role jwt"),
    ("LM-SEC-010", {".env": "SUPABASE_KEY=" + jwt("anon")}, False, "anon jwt is public"),
    ("LM-SEC-011", {"src/fb.js": "apiKey: 'AIza" + K + "abc'"}, True, "google key reported as info"),
    ("LM-SEC-012", {"src/a.ts": "const k = import.meta.env.VITE_OPENAI_API_KEY;"}, True, "vite openai"),
    ("LM-SEC-012", {"src/a.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;"}, True, "next service role"),
    ("LM-SEC-012", {"src/a.ts": "const k = import.meta.env.VITE_FIREBASE_API_KEY;"}, False, "firebase web key is public"),
    ("LM-SEC-012", {"src/a.ts": "const k = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;"}, False, "publishable"),
    ("LM-SEC-013", {"config.py": "DB_PASSWORD = 'Tr0ub4dor&3xyzQ'"}, True, "hard-coded password"),
    ("LM-SEC-013", {"config.py": "DB_PASSWORD = os.environ['DB_PASSWORD']"}, False, "env reference"),
    ("LM-SEC-013", {"config.py": "API_KEY = 'your-api-key-here-123'"}, False, "placeholder"),
    ("LM-SEC-013", {".env.example": "API_SECRET=abc123def456ghi789"}, False, "example file"),
    ("LM-SEC-014", {".env": "A=1", ".gitignore": "node_modules\n"}, True, ".env not ignored"),
    ("LM-SEC-014", {".env": "A=1", ".gitignore": ".env\n"}, False, ".env ignored"),
    # ---------------- AI
    ("LM-AI-001", {"src/chat.ts": "new OpenAI({ apiKey, dangerouslyAllowBrowser: true })"}, True, "browser sdk"),
    ("LM-AI-002", {"src/components/Chat.tsx": "fetch('https://api.openai.com/v1/chat/completions')"}, True, "client call"),
    ("LM-AI-002", {"server/chat.js": "fetch('https://api.openai.com/v1/chat/completions')"}, False, "server call ok"),
    ("LM-AI-003", {"server/p.js": "messages: [{ role: 'system', content: `Help ${user.name}` }]"}, True, "user in system"),
    ("LM-AI-003", {"server/p.js": "messages: [{ role: 'system', content: 'Help' }, { role: 'user', content: q }]"}, False, "separate user msg"),
    ("LM-AI-004", {"package.json": '{"dependencies":{"openai":"4"}}', "server/a.js": "x()"}, True, "no rate limit"),
    ("LM-AI-004", {"package.json": '{"dependencies":{"openai":"4","express-rate-limit":"7"}}', "server/a.js": "app.use(rateLimit())"}, False, "rate limited"),
    ("LM-AI-005", {"server/x.js": "eval(completion.choices[0].message.content)"}, True, "eval model output"),
    # ---------------- business logic
    ("LM-BIZ-001", {"server/c.js": "charge(req.body.amount)"}, True, "client amount"),
    ("LM-BIZ-001", {"server/c.js": "charge(product.amount)"}, False, "server amount"),
    ("LM-BIZ-001", {"src/components/Cart.tsx": "setTotal(cart.total)"}, False, "client UI total"),
    ("LM-BIZ-002", {"server/o.js": "order.isPaid = req.body.isPaid"}, True, "client paid flag"),
    ("LM-BIZ-003", {"server/w.js": "const stripe = require('stripe')();\napp.post('/webhook', (req) => handle(JSON.parse(req.body)))"}, True, "unsigned stripe webhook"),
    ("LM-BIZ-003", {"server/w.js": "const stripe = require('stripe')();\napp.post('/webhook', (req) => stripe.webhooks.constructEvent(req.body, sig, s))"}, False, "signed"),
    ("LM-BIZ-004", {"server/w.js": "app.post('/api/webhooks', (req) => handle(req.body))"}, True, "generic webhook"),
    ("LM-BIZ-004", {"server/w.js": "app.post('/api/webhooks', (req) => { verifySignature(req); handle(req.body) })"}, False, "verified"),
    # ---------------- access control
    ("LM-AC-001", {"server/u.js": "await User.findByIdAndUpdate(id, req.body)"}, True, "mass assignment"),
    ("LM-AC-001", {"server/u.js": "await db.insert({ ...req.body, owner })"}, True, "spread body"),
    ("LM-AC-001", {"server/u.js": "await User.findByIdAndUpdate(id, { name: req.body.name })"}, False, "allowlisted field"),
    ("LM-AC-002", {"server/u.js": "if (req.body.isAdmin) grant()"}, True, "client admin flag"),
    ("LM-AC-003", {"src/App.tsx": "const admin = localStorage.getItem('isAdmin')"}, True, "role in localStorage"),
    ("LM-AC-003", {"src/App.tsx": "const theme = localStorage.getItem('theme')"}, False, "theme"),
    ("LM-AC-004", {"server/a.js": "jwt.verify(t, k, { algorithms: ['none'] })"}, True, "alg none"),
    ("LM-AC-005", {"server/a.js": "const u = jwt.decode(token)"}, True, "decode only"),
    ("LM-AC-005", {"server/a.js": "const u = jwt.verify(token, key)"}, False, "verify"),
    ("LM-AC-006", {"server/a.js": "jwt.verify(t, k, { ignoreExpiration: true })"}, True, "ignore exp"),
    ("LM-AC-007", {"server/a.js": "app.use(cors({ origin: '*', credentials: true }))"}, True, "cors * + creds"),
    ("LM-AC-007", {"server/a.js": "app.use(cors({ origin: ['https://a.com'], credentials: true }))"}, False, "allowlist"),
    # ---------------- injection
    ("LM-INJ-001", {"server/q.js": "db.query(`SELECT * FROM t WHERE id = ${req.params.id}`)"}, True, "template sql"),
    ("LM-INJ-001", {"server/q.py": "cur.execute(f\"SELECT * FROM t WHERE id = {uid}\")"}, True, "f-string sql"),
    ("LM-INJ-001", {"server/q.js": "db.query('SELECT * FROM t WHERE id = $1', [id])"}, False, "parameterized"),
    ("LM-INJ-002", {"src/A.tsx": "<div dangerouslySetInnerHTML={{ __html: html }} />"}, True, "react html"),
    ("LM-INJ-002", {"src/a.js": "el.innerHTML = userBio;"}, True, "innerHTML var"),
    ("LM-INJ-002", {"src/a.js": "el.innerHTML = '';"}, False, "innerHTML clear"),
    ("LM-INJ-002", {"src/a.js": "el.textContent = userBio;"}, False, "textContent"),
    ("LM-INJ-003", {"server/x.js": "const r = eval(req.body.expr)"}, True, "eval"),
    ("LM-INJ-003", {"server/x.py": "subprocess.run(cmd, shell=True)"}, True, "shell=True"),
    ("LM-INJ-003", {"server/x.py": "subprocess.run(['ls', path])"}, False, "arg list"),
    ("LM-INJ-004", {"server/x.js": "User.find(req.query)"}, True, "nosql"),
    ("LM-INJ-005", {"server/x.js": "await fetch(req.body.url)"}, True, "ssrf"),
    ("LM-INJ-006", {"server/x.js": "res.sendFile(path.join(base, req.params.name))"}, True, "path traversal"),
    # ---------------- config
    ("LM-CFG-001", {"server/x.js": "new https.Agent({ rejectUnauthorized: false })"}, True, "tls off"),
    ("LM-CFG-002", {"app.py": "app.run(debug=True)"}, True, "flask debug"),
    ("LM-CFG-003", {"android/app/src/main/AndroidManifest.xml": '<application android:usesCleartextTraffic="true">'}, True, "cleartext"),
    # ---------------- firebase
    ("LM-FB-001", {"firestore.rules": "match /a/{id} { allow read, write: if true; }"}, True, "open write"),
    ("LM-FB-001", {"firestore.rules": "match /a/{id} { allow write: if false; }"}, False, "closed"),
    ("LM-FB-002", {"firestore.rules": "allow read, write: if request.time < timestamp.date(2030, 1, 1);"}, True, "test mode"),
    ("LM-FB-003", {"firestore.rules": "match /a/{id} { allow update: if request.auth != null; }"}, True, "any user update"),
    ("LM-FB-003", {"firestore.rules": "match /a/{id} { allow update: if request.auth.uid == resource.data.owner; }"}, False, "owner"),
    ("LM-FB-004", {"firestore.rules": "match /{document=**} { allow read: if request.auth != null; }"}, True, "catch-all"),
    ("LM-FB-005", {"functions/index.js": "exports.f = onCall(async (request) => grant(request.data.uid))"}, True, "callable no auth"),
    ("LM-FB-005", {"functions/index.js": "exports.f = onCall(async (request) => { if (!request.auth) throw e; })"}, False, "callable auth"),
    ("LM-FB-006", {"functions/index.js": "const admin = require('firebase-admin');\nexports.f = onRequest(async (req, res) => admin.firestore())"}, True, "onRequest admin"),
    ("LM-FB-007", {"database.rules.json": '{"rules": {".read": true}}'}, True, "rtdb open"),
    ("LM-FB-007", {"database.rules.json": '{"rules": {".read": "auth != null"}}'}, False, "rtdb auth"),
    ("LM-FB-008", {"firestore.rules": "match /products/{id} { allow read: if true; }"}, True, "public read"),
    ("LM-FB-009", {"firestore.rules": "match /ratings/{id} { allow create: if request.auth != null; }"}, True, "any create"),
    # ---------------- supabase
    ("LM-SB-001", {**SB_PKG, "supabase/migrations/1.sql": "create table public.notes (id int);"}, True, "no rls"),
    ("LM-SB-001", {**SB_PKG, "supabase/migrations/1.sql": "create table public.notes (id int);\nalter table public.notes enable row level security;"}, False, "rls on"),
    ("LM-SB-001", {"db/1.sql": "create table notes (id int);"}, False, "plain postgres, no supabase"),
    ("LM-SB-002", {**SB_PKG, "supabase/migrations/1.sql": 'create policy "p" on public.n for delete using (true);'}, True, "delete true"),
    ("LM-SB-003", {**SB_PKG, "supabase/migrations/1.sql": 'create policy "p" on public.n for select using (true);'}, True, "select true"),
    # ---------------- project level
    ("LM-SUP-001", {"package.json": '{"dependencies":{}}'}, True, "no lockfile"),
    ("LM-SUP-001", {"package.json": '{"dependencies":{}}', "package-lock.json": "{}"}, False, "lockfile"),
    ("LM-QA-001", {"a.py": "x = 1"}, True, "no tests"),
    ("LM-QA-001", {"a.py": "x = 1", "tests/test_a.py": "def test(): pass"}, False, "has tests"),
    # ---------------- suppression & test files
    ("LM-INJ-003", {"server/x.js": "eval(code) // lastmile-ignore: LM-INJ-003 sandboxed REPL"}, False, "suppressed inline"),
    ("LM-INJ-003", {"server/x.test.js": "eval(code)"}, False, "test file"),
]


def run(files):
    tmp = Path(tempfile.mkdtemp())
    for rel, content in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    out = tmp / ".out"
    lm.main(["scan", str(tmp), "--out", str(out), "--builtin-only", "--no-history", "--fail-on", "none"])
    doc = json.loads((out / "findings.json").read_text(encoding="utf-8"))
    return {f["rule"] for f in doc["findings"] if f["status"] == "open"}, doc


class Corpus(unittest.TestCase):
    def test_cases(self):
        for rule, files, should, label in CASES:
            with self.subTest(rule=rule, case=label):
                found, _ = run(files)
                if should:
                    self.assertIn(rule, found, f"FALSE NEGATIVE: {label}")
                else:
                    self.assertNotIn(rule, found, f"FALSE POSITIVE: {label}")

    def test_every_rule_has_a_positive_case(self):
        catalog = (ROOT / "skills/lastmile-audit/references/rule-catalog.md").read_text(encoding="utf-8")
        import re
        all_ids = set(re.findall(r"^\| (LM-[A-Z]+-\d{3}) ", catalog, re.M))
        positives = {r for r, _, s, _ in CASES if s}
        self.assertEqual(sorted(all_ids - positives), [], "rules without a true-positive test")

    def test_no_secret_material_in_any_output(self):
        files = {".env": "STRIPE=sk_" + "live_" + K + "\nSB=" + jwt("service_role") + "\nVITE_OPENAI_API_KEY=sk-" + "proj-" + K + K,
                 "src/x.js": "const a = { s: 'sk_" + "live_" + K + "', h: '" + HEX + "' }; // VITE_OPENAI_API_KEY"}
        _, doc = run(files)
        blob = json.dumps(doc) + json.dumps(lm.to_sarif(doc["findings"]))
        for needle in (K, jwt("service_role"), HEX):
            self.assertNotIn(needle, blob)


class SafeReadCommands(unittest.TestCase):
    def test_show_and_grep_redact(self):
        import contextlib, io
        tmp = Path(tempfile.mkdtemp())
        (tmp / ".env").write_text("STRIPE=sk_" + "live_" + K + "\nDB_PASSWORD=" + K[:14] + "\nSB=" + jwt("service_role") + "\n")
        for argv in (["show", str(tmp / ".env")], ["grep", "STRIPE|PASSWORD|SB", str(tmp)]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                lm.main(argv)
            out = buf.getvalue()
            self.assertIn("REDACTED", out)
            for needle in (K, K[:14], jwt("service_role")):
                self.assertNotIn(needle, out, argv[0])


if __name__ == "__main__":
    unittest.main()
