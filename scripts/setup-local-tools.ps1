# @part Q1 fixes | author: fixer-01
# @fix U-9 | author: fixer-01
<#
.SYNOPSIS
  Builds / installs the optional passive local tools into tools_bin\ (git- and docker-ignored). No administrator rights needed.

.DESCRIPTION
  Reproduces what the app expects in TOOLS_BIN_DIR (default .\tools_bin):
    tools_bin\subfinder.exe                      built from the checked-out sources in github_tools\subfinder
    tools_bin\amass.exe, amass_engine.exe        built from github_tools\amass
    tools_bin\venvs\theharvester\Scripts\theHarvester.exe   pip-installed (non-editable) from github_tools\theHarvester
    tools_bin\venvs\spiderfoot\{Scripts\python.exe,src\sf.py}  copy of github_tools\spiderfoot + its requirements

  Everything is pinned by the sources that are checked out in github_tools (their commit/tag): nothing is cloned or fetched
  from a git host. The only network access is Go module downloads (go build) and PyPI downloads (pip install of the tools'
  own requirements). Nothing under github_tools is ever executed by the app; the app runs only the copies built here.

.PARAMETER Tools
  Which tools to set up (default: all). Any of: subfinder, amass, theharvester, spiderfoot.
.PARAMETER Force
  Rebuild / recreate even when the output already exists.
.PARAMETER GoBin
  Directory containing go.exe (default: PATH, then C:\Program Files\Go\bin).
.PARAMETER Python314 / Python311
  Interpreters for theHarvester (needs 3.14+) and SpiderFoot (its pinned requirements need 3.11 or older). Defaults: `py -3.14`
  / `py -3.11` launcher selectors.
#>
[CmdletBinding()]
param(
  [string[]]$Tools = @("subfinder", "amass", "theharvester", "spiderfoot"),
  [switch]$Force,
  [string]$GoBin = "",
  [string]$Python314 = "-3.14",
  [string]$Python311 = "-3.11"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root "github_tools"
$bin = if ($env:TOOLS_BIN_DIR) { (Resolve-Path -LiteralPath $env:TOOLS_BIN_DIR -ErrorAction SilentlyContinue).Path } else { Join-Path $root "tools_bin" }
if (-not $bin) { $bin = Join-Path $root "tools_bin" }
New-Item -ItemType Directory -Force -Path $bin, (Join-Path $bin "venvs") | Out-Null

function Say($m) { Write-Host "[setup-local-tools] $m" }

function Find-Go {
  if ($GoBin) { return Join-Path $GoBin "go.exe" }
  $cmd = Get-Command go -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $default = "C:\Program Files\Go\bin\go.exe"
  if (Test-Path $default) { return $default }
  throw "Go was not found. Install Go (https://go.dev/dl/) or pass -GoBin."
}

function Build-Go($name, $dir, $package, $output) {
  $target = Join-Path $bin $output
  if ((Test-Path $target) -and -not $Force) { Say "$output exists, skipping (use -Force to rebuild)"; return }
  $go = Find-Go
  Say "building $output from github_tools\$dir ($package)"
  Push-Location (Join-Path $src $dir)
  try {
    $env:CGO_ENABLED = "0"
    & $go build -trimpath -o $target $package
    if ($LASTEXITCODE -ne 0) { throw "go build failed for $name" }
  } finally { Pop-Location }
}

function New-Venv($selector, $path) {
  if ((Test-Path (Join-Path $path "Scripts\python.exe")) -and -not $Force) { return }
  if (Test-Path $path) { Remove-Item -Recurse -Force $path }
  & py $selector -m venv $path
  if ($LASTEXITCODE -ne 0) { throw "could not create a venv with 'py $selector'" }
  & (Join-Path $path "Scripts\python.exe") -m pip install --quiet --upgrade pip
}

foreach ($tool in $Tools) {
  switch ($tool.ToLowerInvariant()) {
    "subfinder" { Build-Go "subfinder" "subfinder" ".\cmd\subfinder" "subfinder.exe" }
    "amass" {
      Build-Go "amass" "amass" ".\cmd\amass" "amass.exe"
      Build-Go "amass_engine" "amass" ".\cmd\amass_engine" "amass_engine.exe"
    }
    "theharvester" {
      $venv = Join-Path $bin "venvs\theharvester"
      if ((Test-Path (Join-Path $venv "Scripts\theHarvester.exe")) -and -not $Force) { Say "theHarvester exists, skipping"; break }
      Say "creating the theHarvester venv (Python 3.14) and installing its pinned requirements"
      New-Venv $Python314 $venv
      # Non-editable install: the venv gets its own copy of the code, github_tools is not referenced at run time.
      & (Join-Path $venv "Scripts\python.exe") -m pip install --quiet --no-cache-dir (Join-Path $src "theHarvester")
      if ($LASTEXITCODE -ne 0) { throw "pip install of theHarvester failed" }
    }
    "spiderfoot" {
      $venv = Join-Path $bin "venvs\spiderfoot"
      if ((Test-Path (Join-Path $venv "src\sf.py")) -and -not $Force) { Say "SpiderFoot exists, skipping"; break }
      Say "creating the SpiderFoot venv (Python 3.11: its pinned requirements do not build on 3.14) and copying its sources"
      New-Venv $Python311 $venv
      $dest = Join-Path $venv "src"
      if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
      New-Item -ItemType Directory -Force -Path $dest | Out-Null
      # Copy, never run in place: sf.py loads its modules relative to its own location.
      robocopy (Join-Path $src "spiderfoot") $dest /E /NFL /NDL /NJH /NJS /XD .git test docs correlations\__pycache__ | Out-Null
      if ($LASTEXITCODE -ge 8) { throw "copying the SpiderFoot sources failed" }
      & (Join-Path $venv "Scripts\python.exe") -m pip install --quiet --no-cache-dir -r (Join-Path $dest "requirements.txt")
      if ($LASTEXITCODE -ne 0) { throw "pip install of the SpiderFoot requirements failed" }
    }
    default { throw "unknown tool '$tool'" }
  }
}
Say "done. Enable with ENABLE_LOCAL_BINARIES=1 (TOOLS_BIN_DIR defaults to .\tools_bin)."
