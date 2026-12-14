<#
verify.ps1 - closing gate for the egress repo.

WHO RUNS IT: an agent with a shell. It does not edit it while it runs.
COMO: powershell -NoProfile -ExecutionPolicy Bypass -File .\verify.ps1

RULES, in order of importance:

1. BEFORE running: check that the file parses.
2. Exit code 1 = do NOT merge. There is no "almost green".
3. If a check fails, fix the CODE under test. Never the check.
4. The critical list is not touched.
5. SPEC.md and tickets are hashed.
6. No commit or push until the script exits 0.
7. If a frozen artefact is missing, it is NOT invented here.
8. Paste the FULL output.
9. An expected failure is reported as expected, not dressed up.

The integrity block aborts with 3 if the copy does not parse, arrives empty, or
keeps the wrong form before a dot or an asterisk.
#>
param(
[string]$Branch   = 'feat/skeleton',
[string]$HashFile = 'SPEC.sha256',
[string]$RepoRoot = ''
);
$ErrorActionPreference = 'Continue';
$script:fails  = New-Object System.Collections.Generic.List[string];
$script:checks = 0;
function Pass([string]$n) { $script:checks++; Write-Host "  PASS  $n" -ForegroundColor Green };
function Fail([string]$n, [string]$d = '') { $script:checks++; $script:fails.Add($n); if ($d) { Write-Host "  FAIL  $n -> $d" -ForegroundColor Red } else { Write-Host "  FAIL  $n" -ForegroundColor Red } };
function Section([string]$t) { Write-Host ''; Write-Host $t -ForegroundColor Cyan };
function Head([string]$text, [int]$n = 6) { if (-not $text) { return }; ($text -split [char]10 | Select-Object -First $n) | ForEach-Object { Write-Host ('        ' + $_) -ForegroundColor DarkYellow } };
$self = if ($PSCommandPath) { $PSCommandPath } else { $MyInvocation.MyCommand.Path };
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $self };
if (-not $RepoRoot -or -not (Test-Path (Join-Path $RepoRoot '.git'))) { Write-Host "No git repo found at '$RepoRoot'." -ForegroundColor Red; exit 1 };
Set-Location $RepoRoot;
$log = Join-Path $env:TEMP 'egress-verify.log';
try { Start-Transcript -Path $log -Force | Out-Null } catch { $log = $null };
Section 'script integrity';
$rawSelf = Get-Content -Raw $self;
$mangled = $false;
if (-not $rawSelf) { Write-Host '  fichero vacio o ilegible' -ForegroundColor Red; $mangled = $true };
try { [scriptblock]::Create($rawSelf) | Out-Null } catch { Write-Host '  no parsea: se perdieron saltos de linea o llaves' -ForegroundColor Red; $mangled = $true };
$badDollar = ([regex]::Matches($rawSelf, '\$\.')).Count;
if ($badDollar -gt 0) { Write-Host ('  ' + $badDollar + ' wrong occurrences with a dot') -ForegroundColor Red; $mangled = $true };
$badStar = ([regex]::Matches($rawSelf, '\$\*')).Count;
if ($badStar -gt 0) { Write-Host ('  ' + $badStar + ' wrong occurrences with an asterisk') -ForegroundColor Red; $mangled = $true };
$anchors = @('-Filter *.py','^\s*code\s*=','\(\s*EgressError\s*\)','^\s*(from|import)\s+tests','[^\n]*ticket\s*','$_[0]');
$bodySelf = (($rawSelf -split [string][char]10) | Where-Object { $_ -notmatch '\$anchors\s*=\s*@\(' }) -join [string][char]10;
foreach ($a in $anchors) { if ($bodySelf -notmatch [regex]::Escape($a)) { Write-Host ('  missing anchor: ' + $a) -ForegroundColor Red; $mangled = $true } };
if ($mangled) { Write-Host 'Broken copy. Rebuild verify.ps1 from the original.' -ForegroundColor Red; if ($log) { Stop-Transcript | Out-Null }; exit 3 };
Pass 'copy intact';
Section 'interpreter';
$py = $null; $pyPre = @(); $cands = @();
$c = Get-Command py -ErrorAction SilentlyContinue; if ($c) { $cands += ,@($c.Source, '-3') };
$c = Get-Command python3 -ErrorAction SilentlyContinue; if ($c) { $cands += ,@($c.Source) };
foreach ($g in (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python" -Filter python.exe -Recurse -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)) { $cands += ,@($g.FullName) };
$c = Get-Command python -ErrorAction SilentlyContinue; if ($c) { $cands += ,@($c.Source) };
foreach ($cand in $cands) {
$exe = $cand[0]; $pre = @(); if ($cand.Count -gt 1) { $pre = @($cand[1]) };
if (-not (Test-Path $exe)) { continue };
$o = (& $exe @pre -c "print(1)" 2>&1 | Out-String);
if ($LASTEXITCODE -eq 0 -and $o.Trim() -eq '1') { $py = $exe; $pyPre = $pre; break };
};
if (-not $py) { Fail 'no usable python interpreter'; Head (($cands | ForEach-Object { $_[0] }) -join [char]10) } else { Pass ('interprete: ' + $py + ' ' + ($pyPre -join ' ')); & $py @pyPre -c "import sys; print(sys.version.split()[0])" 2>&1 | ForEach-Object { Write-Host ('        ' + $_) } };
if (-not $py) { Write-Host 'Without python there is nothing to verify.' -ForegroundColor Red; if ($log) { Stop-Transcript | Out-Null }; exit 1 };
Section 'repo state';
$b = (git rev-parse --abbrev-ref HEAD).Trim();
if ($b -eq $Branch -or $b -eq 'main') { Pass "rama $b" } else { Fail 'branch' "you are on '$b', expected '$Branch' or main" };
Write-Host ('  HEAD ' + (git rev-parse --short HEAD));
$st = git status --porcelain;
if (-not $st) { Pass 'clean tree' } else { Fail 'clean tree' ($st -join ' | ') };
git rev-parse --verify --quiet main | Out-Null;
$hasMain = ($LASTEXITCODE -eq 0);
if ($hasMain) { Pass 'main ref exists' } else { Fail 'main ref missing' };
Section 'frozen SPEC and tickets';
git rev-parse --verify origin/main 2>$null | Out-Null; $baseRef = if ($LASTEXITCODE -eq 0) { 'origin/main' } else { 'main' };
if ($hasMain) { git diff --quiet $baseRef -- SPEC.md 2>$null; if ($LASTEXITCODE -eq 0) { Pass ('SPEC.md unchanged vs ' + $baseRef) } else { Fail ('SPEC.md modified vs ' + $baseRef) }; if (Test-Path tickets) { git diff --quiet $baseRef -- tickets 2>$null; if ($LASTEXITCODE -eq 0) { Pass ('tickets unchanged vs ' + $baseRef) } else { Fail ('tickets modified vs ' + $baseRef) } } else { Fail 'tickets/ missing' } };
$specHash = { $t = [IO.File]::ReadAllText((Join-Path $RepoRoot 'SPEC.md')); $t = $t -replace [string][char]13, ''; $t = $t -replace [string][char]0xFEFF, ''; $t = $t -replace '(?m)^hash:.*$', 'hash:'; $tmp = [IO.Path]::GetTempFileName(); [IO.File]::WriteAllText($tmp, $t); $h = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower(); Remove-Item $tmp -Force; $h };
if (-not (Test-Path $HashFile)) { Fail 'hash file' "missing $HashFile" } else { $want = ((Get-Content $HashFile -Raw) -replace [string][char]0xFEFF, '').Trim().Split()[0].ToLower(); $got = & $specHash; if ($want -eq $got) { Pass 'SPEC hash matches' } else { Fail 'SPEC hash' "frozen $want, actual $got" } };
Section 'expected files';
$required = @('SPEC.md','TRACE.md','.claude/settings.json','egress/errors.py','egress/guards.py','egress/state.py','egress/model/hypothesis.py','egress/model/veracity.py','egress/model/interest.py','egress/model/honeypot.py','egress/model/observation.py','egress/infer/topology.py','egress/analyze/leaks.py','egress/analyze/posture.py','egress/analyze/cve.py','egress/plan/order.py','egress/plan/validate.py','egress/report/partition.py','egress/report/render.py','tests/conftest.py');
foreach ($f in $required) { if (Test-Path $f) { Pass "exists $f" } else { Fail "missing $f" } };
Section 'compilation';
if (Test-Path egress) { $cout = (& $py @pyPre -m compileall -q egress 2>&1 | Out-String); if ($LASTEXITCODE -eq 0) { Pass 'egress compiles' } else { Fail 'egress compileall'; Head $cout } } else { Fail 'egress/ missing' };
Section 'suite: green and deterministic';
$out1 = (& $py @pyPre -m pytest -q 2>&1 | Out-String); $c1 = $LASTEXITCODE;
$out2 = (& $py @pyPre -m pytest -q 2>&1 | Out-String); $c2 = $LASTEXITCODE;
$n1 = [regex]::Match($out1,'(\d+) passed').Groups[1].Value;
$n2 = [regex]::Match($out2,'(\d+) passed').Groups[1].Value;
if ($c1 -eq 0) { Pass 'pass 1 green' } else { Fail 'pass 1'; Head $out1 };
if ($c2 -eq 0) { Pass 'pass 2 green' } else { Fail 'pass 2'; Head $out2 };
if ($n1 -and $n2 -and $n1 -eq $n2) { Pass "same count in both passes ($n1)" } else { Fail 'unstable count' "$n1 vs $n2" };
if (-not $n1) { Fail 'no passed test count' } elseif ($out1 -match '\d+ (failed|error)') { Fail 'failures or errors in the output' } else { Pass 'no failed or error' };
Section 'critical tests present';
$collected = (& $py @pyPre -m pytest --collect-only -q 2>&1 | Out-String);
$critical = @('test_errors.py::test_no_egresserror_subclass_declared_outside_errors_py','test_leaks.py::test_a_csp_header_becomes_a_finding','test_posture.py::test_a_shipped_page_is_named_by_its_marker','test_cve.py::test_a_vulnerable_banner_names_the_cve_and_the_version','test_errors.py::test_each_subclass_has_a_stable_non_generic_code','test_guards.py::test_loopback_only_is_rejected','test_guards.py::test_panic_is_idempotent','test_guards.py::test_machine_attribute_set_is_known','test_order.py::test_run_cap_matches_racha_max','test_partition.py::test_candidates_are_never_color_eligible','test_render.py::test_candidates_never_green_even_when_they_meet_the_condition','test_render_cmdblock.py::test_command_line_is_four_spaces_and_dollar','test_proc_route.py::test_parse_proc_route_default_line','test_validate.py::test_validate_rejects_why_unverified_in_tier_main','test_veracity.py::test_veracity_ignores_semantic_kind','test_hypothesis.py::test_hypothesis_required_keys_are_exactly_spec_16','test_honeypot.py::test_honeypot_never_suppresses','test_topology.py::test_never_B_below_four_signals','test_interest.py::test_interest_gate_never_reaches_the_cap');
if (-not $collected.Trim()) { Fail 'collect-only empty'; Head $collected };
foreach ($t in $critical) { if ($collected -match [regex]::Escape($t)) { Pass "present $t" } else { Fail "missing $t" } };
Section 'code invariants';
$src = @();
if (Test-Path egress) { $src = @(Get-ChildItem egress -Recurse -Filter *.py) };
if ($src.Count -eq 0) { Fail 'no .py under egress/' } else {
$h = $src | Where-Object FullName -NotMatch 'errors\.py$' | Select-String -Pattern 'EgressError\(';
if (-not $h) { Pass 'EgressError not instantiated outside errors.py' } else { Fail 'EgressError outside errors.py' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Select-String -Pattern 'time\.sleep';
if (-not $h) { Pass 'no time.sleep' } else { Fail 'time.sleep found' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Where-Object FullName -NotMatch 'cli\.py$' | Select-String -Pattern '\bprint\(';
if (-not $h) { Pass 'no print outside the CLI' } else { Fail 'print found in egress' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Select-String -Pattern 'breakpoint\(|import pdb';
if (-not $h) { Pass 'no breakpoint or pdb' } else { Fail 'debugging left' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Select-String -Pattern 'TODO|FIXME|XXX';
if (-not $h) { Pass 'no TODO/FIXME' } else { Fail 'TODO/FIXME found' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Select-String -Pattern '^\s*(from|import)\s+tests';
if (-not $h) { Pass 'egress does not import tests' } else { Fail 'egress imports tests' (($h.Path | Select-Object -Unique) -join ', ') };
};
Section 'errors: one definition, one code';
if (-not (Test-Path 'egress/errors.py')) { Fail 'egress/errors.py missing' } else {
$lines = @(Get-Content 'egress/errors.py');
if ($lines -match '^\s*code\s*=\s*"E_GENERIC"') { Pass 'base declares E_GENERIC' } else { Fail 'base without E_GENERIC' };
$declared = 0; $bad = @(); $codes = @();
for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^class\s+(\w+)\s*\(\s*EgressError\s*\)\s*:') { $declared++; $cls = $Matches[1]; $window = @($lines | Select-Object -Skip ($i + 1) -First 3); $hit = $window | Where-Object { $_ -match '^\s+code\s*=\s*"([^"]+)"' } | Select-Object -First 1; if (-not $hit) { $bad += "$cls sin code"; continue }; $null = $hit -match '^\s+code\s*=\s*"([^"]+)"'; $code = $Matches[1]; $codes += $code; if ($cls -cmatch '^E[^a-z]+$') { if ($code -cne $cls) { $bad += "$cls con code '$code'" } } elseif ($code -cnotmatch '^E[^a-z]+$') { $bad += "$cls con code no valido '$code'" } } };
if ($declared -ge 6) { Pass "error classes declared ($declared)" } else { Fail 'missing error classes' "$declared" };
if (-not $bad) { Pass 'each class has its own valid code' } else { Fail 'incoherent codes' ($bad -join '; ') };
$dup = @($codes | Group-Object | Where-Object Count -gt 1 | ForEach-Object Name);
if (-not $dup) { Pass 'unique codes' } else { Fail 'duplicate codes' ($dup -join ', ') };
};
Section '.claude/settings.json';
git ls-files --error-unmatch .claude/settings.json 2>$null | Out-Null;
if ($LASTEXITCODE -eq 0) { Pass 'is tracked' } else { Fail 'not tracked' };
if (Test-Path .claude/settings.json) { $raw = Get-Content .claude/settings.json -Raw; if ($raw -match 'Edit\(\./tests/\*\*\)') { Pass 'allows editing tests' } else { Fail 'missing Edit of tests' }; if ($raw -match '\r?\n$') { Pass 'ends with a newline' } else { Fail 'no final newline' } } else { Fail '.claude/settings.json missing' };
Section 'CODEOWNERS';
if (Test-Path CODEOWNERS) { $co = Get-Content CODEOWNERS -Raw; foreach ($p in @('SPEC\.md','tickets','tests')) { if ($co -match $p) { Pass "covers $p" } else { Fail "does not cover $p" } } } else { Fail 'CODEOWNERS missing' };
Section 'bidirectional TRACE';
if (Test-Path TRACE.md) {
$trace = Get-Content TRACE.md -Raw -Encoding UTF8;
$spec = Get-Content SPEC.md -Raw -Encoding UTF8;
$pairs = [regex]::Matches($trace, '^\|\s*[^0-9|]*([0-9]+[0-9A-Za-z.]*)[^|]*\|\s*([0-9A-Za-z]+)\s*\|', 'Multiline');
if ($pairs.Count -eq 0) { $pairs = [regex]::Matches($trace, 'SPEC\s*[^0-9]{0,3}([0-9]+[0-9A-Za-z.]*)[^\n]*ticket\s*([0-9A-Za-z]+)', 'Multiline') };
if ($pairs.Count -eq 0) { Fail 'TRACE without recognisable pairs'; Head $trace 6 } else { Pass ('pairs found: ' + $pairs.Count) };
foreach ($m in $pairs) { $sec = $m.Groups[1].Value; $tid = $m.Groups[2].Value; if ($spec -match ('[^0-9]' + [regex]::Escape($sec) + '(?![0-9A-Za-z.])')) { Pass "section exists $sec" } else { Fail "section missing $sec" }; if (Get-ChildItem -Path . -Filter "*$tid*.md" -Recurse -ErrorAction SilentlyContinue) { Pass "ticket exists $tid" } else { Fail "ticket missing $tid" } };
foreach ($tf in Get-ChildItem -Path . -Filter 'ticket*.md' -Recurse -ErrorAction SilentlyContinue) { $id = ($tf.BaseName -replace '^ticket',''); $refs = [regex]::Matches((Get-Content $tf.FullName -Raw -Encoding UTF8), '^SPEC:\s*(.+)$', 'Multiline'); foreach ($r2 in $refs) { foreach ($tok in ($r2.Groups[1].Value -split ',')) { $tok = ($tok.Trim() -replace '[^0-9A-Za-z.]',''); if (-not $tok) { continue }; $pat = '^\|\s*[^0-9|]*' + [regex]::Escape($tok) + '(?![0-9A-Za-z.])[^|]*\|\s*' + [regex]::Escape($id) + '\s*\|'; if ([regex]::Matches($trace, $pat, 'Multiline').Count -gt 0) { Pass "TRACE records $tok of $id" } else { Fail "TRACE without pair for $tok of $id" } } } };
} else { Fail 'TRACE.md missing' };
Section 'CLI (if it exists)';
if (Test-Path egress/cli.py) { $u = 'https' + '://' + 'dmz' + '.example'; & $py @pyPre -m egress.cli --help 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { Pass 'help exits 0' } else { Fail 'help does not exit 0' }; $js = (& $py @pyPre -m egress.cli $u --transport fake --format json 2>$null | Out-String); if ($LASTEXITCODE -eq 0) { Pass 'run exits 0' } else { Fail 'run does not exit 0' "$LASTEXITCODE" }; $js | & $py @pyPre -c "import sys,json; json.loads(sys.stdin.read())" 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { Pass 'json parseable' } else { Fail 'json not parseable' }; $d = $js | ConvertFrom-Json; if (@($d.header.PSObject.Properties).Count -eq 18 -and $null -ne $d.main -and $null -ne $d.candidates) { Pass 'report carries header, main and candidates' } else { Fail 'report shape' } } else { Write-Host '  (sin cli.py todavia, se salta)' -ForegroundColor DarkGray };
Write-Host '';
if ($script:fails.Count -eq 0) { Write-Host "OK - $($script:checks) checks" -ForegroundColor Green; if ($log) { Stop-Transcript | Out-Null }; exit 0 };
Write-Host "FAILING $($script:fails.Count) of $($script:checks):" -ForegroundColor Red;
$script:fails | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red };
if ($log) { Write-Host "transcripcion: $log" -ForegroundColor DarkGray; Stop-Transcript | Out-Null };
exit 1;
