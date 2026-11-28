# LastMile Audit: brand

**Tagline:** Security before you ship. · أمان قبل الإطلاق

**Mark:** a shield with a check (the release gate) at the end of a converging road (the last mile).

| Token | Hex | Use |
|---|---|---|
| Ink | `#080B10` | Backgrounds, mark tile |
| Slate | `#253D50` | Road, cards |
| Cyan | `#54CBFF` | Primary accent (shared with the AlaaQuraishi profile identity) |
| Light cyan | `#7FD9FF` | Gradient top, highlights |
| Deep cyan | `#1E9BD7` | Gradient bottom, light-theme accent |
| Paper | `#F1F6FB` | Light backgrounds |
| Signal red | `#F43F5E` | BLOCKED state only |
| Amber | `#F59E0B` | REVIEW state only |

**Type:** Inter Display (wordmark, headings), JetBrains Mono (CLI, rule IDs).

**Files:**
- `logo-mark.svg` / `logo-mark.png`: app icon
- `logo-dark.png` / `logo-light.png`: horizontal lockups
- `social-preview.png`: 1280×640, for GitHub → Settings → Social preview

To change the palette, edit the tokens in `tools/brand/render.js` and `logo-mark.svg`, then run `node tools/brand/render.js` (needs Playwright).
