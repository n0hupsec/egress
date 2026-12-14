<# TRACE.md bidirectional (SPEC §27). Fails if a pair does not resolve. #>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$trace = Get-Content (Join-Path $root 'TRACE.md') -Raw -Encoding UTF8
$spec  = Get-Content (Join-Path $root 'SPEC.md') -Raw -Encoding UTF8
$errors = New-Object System.Collections.Generic.List[string]

$rows = [regex]::Matches($trace, '(?m)^\|\s*[^0-9|]*\xA7?([0-9]+[0-9A-Za-z.]*)[^|]*\|\s*([0-9A-Za-z]+)\s*\|')
$seen = @{}
foreach ($m in $rows) {
  $key = ($trace.Substring($m.Index) -split "\r?\n")[0].Trim()
  if ($seen.ContainsKey($key)) { $errors.Add("duplicate row: $key") } else { $seen[$key] = $true }
}
foreach ($line in ($trace -split "`n")) {
  if ($line -match '\|\|') { $errors.Add("two rows on one line") }
}
foreach ($m in $rows) {
  $sec = $m.Groups[1].Value
  $tid = $m.Groups[2].Value
  if ($spec -notmatch ('[^0-9]' + [regex]::Escape($sec) + '(?![0-9A-Za-z.])')) { $errors.Add("missing section: $sec") }
  $hit = Get-ChildItem -Path $root -Filter "ticket$tid.md" -Recurse -ErrorAction SilentlyContinue
  if (-not $hit) { $hit = Get-ChildItem -Path $root -Filter "tickets$tid.md" -Recurse -ErrorAction SilentlyContinue }
  if (-not $hit) { $errors.Add("missing ticket: $tid") }
}

foreach ($f in Get-ChildItem -Path $root -Filter 'ticket*.md' -Recurse -ErrorAction SilentlyContinue) {
  $tid = $f.BaseName -replace '^tickets?',''
  $m = [regex]::Match((Get-Content $f.FullName -Raw -Encoding UTF8), '(?m)^SPEC:\s*(.+)$')
  if (-not $m.Success) { continue }
  foreach ($tok in ($m.Groups[1].Value -split ',')) {
    $t = ($tok.Trim() -replace '[^0-9A-Za-z.]','')
    if (-not $t) { continue }
    $pat = '(?m)^\|\s*[^0-9|]*\xA7?' + [regex]::Escape($t) + '(?![0-9A-Za-z.])[^|]*\|\s*' + [regex]::Escape($tid) + '\s*\|'
    if ([regex]::Matches($trace, $pat).Count -eq 0) { $errors.Add("no pair for section $t of $tid") }
  }
}

if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Host $_ }; exit 1 }
Write-Host "TRACE ok: $($rows.Count) pairs"
