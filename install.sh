#!/usr/bin/env bash
# LastMile Audit installer: copies the skill into Claude Code and/or Codex.
#   curl -fsSL https://raw.githubusercontent.com/AlaaQuraishi/lastmile-audit/main/install.sh | bash
#   bash install.sh --agent claude|codex|all [--project] [--ref v0.2.0]
set -euo pipefail
REPO="${LASTMILE_REPO:-AlaaQuraishi/lastmile-audit}"
REF="main"; AGENT="all"; SCOPE="user"
while [ $# -gt 0 ]; do
  case "$1" in
    --agent) AGENT="$2"; shift 2;;
    --project) SCOPE="project"; shift;;
    --ref) REF="$2"; shift 2;;
    -h|--help) sed -n '2,5p' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

SRC=""
HERE=""
# Use the local checkout only when this script is a real file (not `curl | bash`).
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
if [ -n "$HERE" ] && [ -f "$HERE/skills/lastmile-audit/SKILL.md" ]; then
  SRC="$HERE/skills/lastmile-audit"
else
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  echo "Downloading $REPO@$REF ..."
  curl -fsSL "https://codeload.github.com/$REPO/tar.gz/$REF" | tar -xz -C "$TMP"
  SRC="$(find "$TMP" -path '*/skills/lastmile-audit' -type d | head -n1)"
  [ -f "$SRC/SKILL.md" ] || { echo "download failed: SKILL.md not found" >&2; exit 1; }
fi

targets=()
base_claude="$HOME/.claude/skills"; base_codex="$HOME/.agents/skills"
if [ "$SCOPE" = "project" ]; then base_claude="./.claude/skills"; base_codex="./.agents/skills"; fi
case "$AGENT" in
  claude) targets=("$base_claude");;
  codex)  targets=("$base_codex");;
  all)    targets=("$base_claude" "$base_codex");;
  *) echo "--agent must be claude, codex or all" >&2; exit 2;;
esac

for dir in "${targets[@]}"; do
  mkdir -p "$dir"
  if [ -d "$dir/lastmile-audit" ]; then rm -rf "$dir/lastmile-audit.bak"; mv "$dir/lastmile-audit" "$dir/lastmile-audit.bak"; fi
  cp -R "$SRC" "$dir/lastmile-audit"
  rm -rf "$dir/lastmile-audit/scripts/__pycache__"
  echo "✓ installed to $dir/lastmile-audit"
done
command -v python3 >/dev/null 2>&1 || echo "! python3 not found: the scanner needs Python 3.9+ (the skill still works without it)."
echo
echo "Next: open your project and ask:  \"Run lastmile-audit on this project before release\""
echo "      (Claude Code: /lastmile-audit)"
