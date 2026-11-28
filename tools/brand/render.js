// Renders the LastMile Audit brand assets from assets/logo-mark.svg.
// Usage: node tools/brand/render.js   (requires Playwright + Chromium; fonts: Inter Display, JetBrains Mono)
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const mark = fs.readFileSync(path.join(ROOT, 'assets/logo-mark.svg'), 'utf8');
const T = { ink: '#080B10', slate: '#253D50', emerald: '#54CBFF', mint: '#7FD9FF', deep: '#1E9BD7', paper: '#F1F6FB', red: '#F43F5E', amber: '#F59E0B' };

const base = `*{margin:0;padding:0;box-sizing:border-box} body{font-family:'Inter Display','Inter',sans-serif}`;

const lockup = (dark) => `<style>${base}
  body{background:transparent} .l{display:flex;align-items:center;gap:28px;padding:24px 32px}
  .m{width:132px;height:132px} .w{font-weight:800;font-size:84px;letter-spacing:-2.5px;color:${dark ? '#F1F6FB' : T.ink};line-height:1}
  .w span{color:${dark ? T.mint : T.deep}} .t{font-family:'JetBrains Mono';font-weight:500;font-size:25px;color:${dark ? '#94A3B8' : '#475569'};margin-top:12px;letter-spacing:.3px}
</style><div class="l"><div class="m">${mark}</div><div><div class="w">LastMile <span>Audit</span></div><div class="t">Security before you ship.</div></div></div>`;

const row = (sev, rule, loc, title) => {
  const c = { CRITICAL: T.red, HIGH: '#FB923C', MEDIUM: T.amber, FIXED: T.mint }[sev];
  return `<div class="r"><b style="color:${c}">${sev.padEnd(8, ' ')}</b><i>${rule}</i><u>${loc}</u><s>${title}</s></div>`;
};

const social = `<style>${base}
  body{width:1280px;height:640px;background:${T.ink};color:#F1F6FB;overflow:hidden;position:relative}
  .glow{position:absolute;width:900px;height:900px;right:-260px;top:-220px;background:radial-gradient(circle, rgba(84,203,255,.20), rgba(84,203,255,0) 62%)}
  .road{position:absolute;left:0;right:0;bottom:0;height:640px;opacity:.07;background:repeating-linear-gradient(90deg,transparent 0 79px,#94A3B8 79px 80px),repeating-linear-gradient(0deg,transparent 0 79px,#94A3B8 79px 80px)}
  .left{position:absolute;left:80px;top:62px;width:600px}
  .m{width:104px;height:104px;margin-bottom:28px}
  h1{font-weight:800;font-size:78px;letter-spacing:-2.6px;line-height:1} h1 span{color:${T.mint}}
  h2{font-weight:600;font-size:38px;letter-spacing:-.6px;margin-top:20px;color:#E2E8F0}
  p{font-size:22px;line-height:1.45;color:#94A3B8;margin-top:18px;max-width:560px}
  .ar{font-family:'DejaVu Sans';direction:rtl;font-size:22px;color:${T.mint};margin-top:16px;text-align:left;unicode-bidi:plaintext}
  .card{position:absolute;right:56px;top:112px;width:548px;background:#101923;border:1px solid #253D50;border-radius:18px;box-shadow:0 30px 80px rgba(0,0,0,.45);overflow:hidden;font-family:'JetBrains Mono';font-size:15px}
  .bar{display:flex;gap:8px;padding:14px 16px;border-bottom:1px solid #253D50;align-items:center;color:#64748B;font-size:13px}
  .bar i{width:11px;height:11px;border-radius:50%;background:#31475B;display:inline-block}
  .body{padding:18px 20px 20px}
  .cmd{color:#94A3B8} .cmd b{color:${T.mint};font-weight:600}
  .gate{margin:12px 0 10px;font-weight:700} .r{display:flex;gap:10px;padding:5px 0;white-space:nowrap;color:#CBD5E1}
  .r b{width:86px;font-weight:700} .r i{font-style:normal;color:#64748B;width:98px} .r u{text-decoration:none;color:#E2E8F0;width:156px;overflow:hidden;text-overflow:ellipsis} .r s{text-decoration:none;color:#94A3B8;overflow:hidden;text-overflow:ellipsis}
  hr{border:0;border-top:1px dashed #253D50;margin:12px 0}
  .ok{color:${T.mint};font-weight:700}
  .tags{position:absolute;left:80px;bottom:40px;display:flex;gap:10px}
  .tags span{font-family:'JetBrains Mono';font-size:15px;color:#CBD5E1;border:1px solid #253D50;background:#101923;padding:7px 12px;border-radius:999px}
</style>
<div class="road"></div><div class="glow"></div>
<div class="left"><div class="m">${mark}</div><h1>LastMile <span>Audit</span></h1><h2>Security before you ship.</h2>
<p>The final pre-release security gate for apps built with AI. Find, prove, fix and verify, right inside your coding agent.</p>
<div class="ar">أمان قبل الإطلاق</div></div>
<div class="card"><div class="bar"><i></i><i></i><i></i>&nbsp; lastmile scan ./my-app</div><div class="body">
<div class="gate">Gate: <span style="color:${T.red}">BLOCKED</span> <span style="color:#64748B;font-weight:400">6 critical · 22 high</span></div>
${row('CRITICAL', 'LM-SEC-003', '.env:1', 'live secret')}
${row('CRITICAL', 'LM-FB-001', 'firestore.rules', 'open writes')}
${row('HIGH', 'LM-BIZ-001', 'server/index.js', 'client price')}
${row('HIGH', 'LM-SB-001', '001_init.sql', 'no RLS')}
<hr><div class="cmd">$ lastmile <b>verify</b> ./my-app</div>
<div class="gate"><span class="ok">26 fixed</span> <span style="color:#64748B;font-weight:400">· 0 new · 21 tests pass</span></div>
</div></div>
<div class="tags"><span>Claude Code</span><span>Codex</span><span>npx skills</span><span>GitHub Action</span><span>MIT</span></div>`;

(async () => {
  const browser = await chromium.launch();
  const shot = async (html, file, w, h, opts = {}) => {
    const page = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: opts.scale || 1 });
    await page.setContent(`<!doctype html><meta charset="utf-8"><body>${html}</body>`);
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: path.join(ROOT, file), omitBackground: !!opts.transparent, clip: opts.clip });
    await page.close();
  };
  await shot(`<style>body{margin:0}</style>${mark}`, 'assets/logo-mark.png', 512, 512, { transparent: true });
  await shot(`<style>body{margin:0}</style>${mark}`, '.claude-plugin/icon.png', 512, 512);
  await shot(lockup(true), 'assets/logo-dark.png', 900, 180, { transparent: true, scale: 2 });
  await shot(lockup(false), 'assets/logo-light.png', 900, 180, { transparent: true, scale: 2 });
  await shot(social, 'assets/social-preview.png', 1280, 640);
  await browser.close();
  console.log('brand assets rendered');
})();
