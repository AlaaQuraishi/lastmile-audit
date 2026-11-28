# LastMile Audit installer for Windows (PowerShell 5+).
#   irm https://raw.githubusercontent.com/AlaaQuraishi/lastmile-audit/main/install.ps1 | iex
#   .\install.ps1 -Agent claude|codex|all [-Project] [-Ref v0.2.0]
param([ValidateSet('claude','codex','all')][string]$Agent = 'all', [switch]$Project, [string]$Ref = 'main')
$ErrorActionPreference = 'Stop'
$Repo = if ($env:LASTMILE_REPO) { $env:LASTMILE_REPO } else { 'AlaaQuraishi/lastmile-audit' }

$src = $null
if ($PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot 'skills/lastmile-audit/SKILL.md'))) {
  $src = Join-Path $PSScriptRoot 'skills/lastmile-audit'
} else {
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ("lastmile-" + [guid]::NewGuid())
  New-Item -ItemType Directory $tmp | Out-Null
  $zip = Join-Path $tmp 'src.zip'
  Write-Host "Downloading $Repo@$Ref ..."
  Invoke-WebRequest "https://codeload.github.com/$Repo/zip/$Ref" -OutFile $zip -UseBasicParsing
  Expand-Archive $zip $tmp
  $src = (Get-ChildItem $tmp -Recurse -Directory | Where-Object { $_.FullName -like '*skills*lastmile-audit' } | Select-Object -First 1).FullName
  if (-not $src) { throw 'download failed: skill folder not found' }
}

$claudeDir = if ($Project) { '.claude/skills' } else { Join-Path $HOME '.claude/skills' }
$codexDir  = if ($Project) { '.agents/skills' } else { Join-Path $HOME '.agents/skills' }
$targets = switch ($Agent) { 'claude' { @($claudeDir) } 'codex' { @($codexDir) } default { @($claudeDir, $codexDir) } }

foreach ($d in $targets) {
  New-Item -ItemType Directory -Force $d | Out-Null
  $dest = Join-Path $d 'lastmile-audit'
  if (Test-Path $dest) { Remove-Item -Recurse -Force "$dest.bak" -ErrorAction SilentlyContinue; Move-Item $dest "$dest.bak" }
  Copy-Item -Recurse $src $dest
  Write-Host "OK installed to $dest"
}
if (-not (Get-Command python -ErrorAction SilentlyContinue) -and -not (Get-Command py -ErrorAction SilentlyContinue)) {
  Write-Warning 'Python 3.9+ not found: the scanner needs it (the skill still works without it).'
}
Write-Host "`nNext: open your project and ask: `"Run lastmile-audit on this project before release`""
