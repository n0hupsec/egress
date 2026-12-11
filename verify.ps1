<#
verify.ps1 — puerta de cierre del repo egress.

QUIEN LO EJECUTA: un agente con shell. No lo edita mientras corre.
COMO: powershell -NoProfile -ExecutionPolicy Bypass -File .\verify.ps1

REGLAS, en orden de importancia:

1. ANTES de ejecutar: comprobar que el fichero parsea.
2. Exit code 1 = NO se mergea. No hay "casi verde".
3. Si un check falla, se arregla el CODIGO bajo prueba. Nunca el check.
4. La lista critical no se toca.
5. SPEC.md y tickets van con hash.
6. No se hace commit ni push hasta que el script salga 0.
7. Si falta un artefacto del congelado, NO se inventa aqui.
8. Se pega la salida COMPLETA.
9. Un fallo esperado se reporta como esperado, no se maquilla.

El bloque de integridad aborta con 3 si la copia no parsea, llego vacia, o
conserva la forma incorrecta delante de un punto o un asterisco.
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
if (-not $RepoRoot -or -not (Test-Path (Join-Path $RepoRoot '.git'))) { Write-Host "No encuentro un repo git en '$RepoRoot'." -ForegroundColor Red; exit 1 };
Set-Location $RepoRoot;
$log = Join-Path $env:TEMP 'egress-verify.log';
try { Start-Transcript -Path $log -Force | Out-Null } catch { $log = $null };
Section 'integridad del script';
$rawSelf = Get-Content -Raw $self;
$mangled = $false;
if (-not $rawSelf) { Write-Host '  fichero vacio o ilegible' -ForegroundColor Red; $mangled = $true };
try { [scriptblock]::Create($rawSelf) | Out-Null } catch { Write-Host '  no parsea: se perdieron saltos de linea o llaves' -ForegroundColor Red; $mangled = $true };
$badDollar = ([regex]::Matches($rawSelf, '\$\.')).Count;
if ($badDollar -gt 0) { Write-Host ('  ' + $badDollar + ' ocurrencias de forma incorrecta con punto') -ForegroundColor Red; $mangled = $true };
$badStar = ([regex]::Matches($rawSelf, '\$\*')).Count;
if ($badStar -gt 0) { Write-Host ('  ' + $badStar + ' ocurrencias de forma incorrecta con asterisco') -ForegroundColor Red; $mangled = $true };
$anchors = @('-Filter *.py','^\s*code\s*=','\(\s*EgressError\s*\)','^\s*(from|import)\s+tests','[^\n]*ticket\s*','$_[0]');
foreach ($a in $anchors) { if ($rawSelf -notmatch [regex]::Escape($a)) { Write-Host ('  falta ancla: ' + $a) -ForegroundColor Red; $mangled = $true } };
if ($mangled) { Write-Host 'Copia rota. Reconstruye verify.ps1 desde el original.' -ForegroundColor Red; if ($log) { Stop-Transcript | Out-Null }; exit 3 };
Pass 'copia integra';
Section 'interprete';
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
if (-not $py) { Fail 'no hay interprete python utilizable'; Head (($cands | ForEach-Object { $_[0] }) -join [char]10) } else { Pass ('interprete: ' + $py + ' ' + ($pyPre -join ' ')); & $py @pyPre -c "import sys; print(sys.version.split()[0])" 2>&1 | ForEach-Object { Write-Host ('        ' + $_) } };
if (-not $py) { Write-Host 'Sin python no hay nada que verificar.' -ForegroundColor Red; if ($log) { Stop-Transcript | Out-Null }; exit 1 };
Section 'estado del repo';
$b = (git rev-parse --abbrev-ref HEAD).Trim();
if ($b -eq $Branch) { Pass "rama $Branch" } else { Fail 'rama' "estas en '$b', se esperaba '$Branch'" };
Write-Host ('  HEAD ' + (git rev-parse --short HEAD));
$st = git status --porcelain;
if (-not $st) { Pass 'arbol limpio' } else { Fail 'arbol limpio' ($st -join ' | ') };
git rev-parse --verify --quiet main | Out-Null;
$hasMain = ($LASTEXITCODE -eq 0);
if ($hasMain) { Pass 'existe la ref main' } else { Fail 'no existe la ref main' };
Section 'SPEC y tickets congelados';
if ($hasMain) { git diff --quiet main -- SPEC.md 2>$null; if ($LASTEXITCODE -eq 0) { Pass 'SPEC.md sin cambios vs main' } else { Fail 'SPEC.md modificado vs main' }; if (Test-Path tickets) { git diff --quiet main -- tickets 2>$null; if ($LASTEXITCODE -eq 0) { Pass 'tickets sin cambios vs main' } else { Fail 'tickets modificados vs main' } } else { Fail 'no existe tickets/' } };
$specHash = { $t = [IO.File]::ReadAllText((Join-Path $RepoRoot 'SPEC.md')); $t = $t -replace [string][char]13, ''; $t = $t -replace [string][char]0xFEFF, ''; $t = $t -replace '(?m)^hash:.*$', 'hash:'; $tmp = [IO.Path]::GetTempFileName(); [IO.File]::WriteAllText($tmp, $t); $h = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower(); Remove-Item $tmp -Force; $h };
if (-not (Test-Path $HashFile)) { Fail 'fichero de hash' "no existe $HashFile" } else { $want = ((Get-Content $HashFile -Raw) -replace [string][char]0xFEFF, '').Trim().Split()[0].ToLower(); $got = & $specHash; if ($want -eq $got) { Pass 'hash del SPEC coincide' } else { Fail 'hash del SPEC' "congelado $want, actual $got" } };
Section 'ficheros esperados';
$required = @('SPEC.md','TRACE.md','.claude/settings.json','egress/errors.py','egress/guards.py','egress/state.py','egress/model/hypothesis.py','egress/model/veracity.py','egress/model/interest.py','egress/model/honeypot.py','egress/model/observation.py','egress/infer/topology.py','egress/plan/order.py','egress/plan/validate.py','egress/report/partition.py','egress/report/render.py','tests/conftest.py');
foreach ($f in $required) { if (Test-Path $f) { Pass "existe $f" } else { Fail "falta $f" } };
Section 'compilacion';
if (Test-Path egress) { $cout = (& $py @pyPre -m compileall -q egress 2>&1 | Out-String); if ($LASTEXITCODE -eq 0) { Pass 'egress compila' } else { Fail 'compileall de egress'; Head $cout } } else { Fail 'no existe egress/' };
Section 'suite: verde y determinista';
$out1 = (& $py @pyPre -m pytest -q 2>&1 | Out-String); $c1 = $LASTEXITCODE;
$out2 = (& $py @pyPre -m pytest -q 2>&1 | Out-String); $c2 = $LASTEXITCODE;
$n1 = [regex]::Match($out1,'(\d+) passed').Groups[1].Value;
$n2 = [regex]::Match($out2,'(\d+) passed').Groups[1].Value;
if ($c1 -eq 0) { Pass 'pasada 1 verde' } else { Fail 'pasada 1'; Head $out1 };
if ($c2 -eq 0) { Pass 'pasada 2 verde' } else { Fail 'pasada 2'; Head $out2 };
if ($n1 -and $n2 -and $n1 -eq $n2) { Pass "mismo recuento en dos pasadas ($n1)" } else { Fail 'recuento inestable' "$n1 vs $n2" };
if (-not $n1) { Fail 'sin recuento de tests pasados' } elseif ($out1 -match '\d+ (failed|error)') { Fail 'hay fallos o errores en la salida' } else { Pass 'sin failed ni error' };
Section 'tests criticos presentes';
$collected = (& $py @pyPre -m pytest --collect-only -q 2>&1 | Out-String);
$critical = @('test_errors.py::test_no_egresserror_subclass_declared_outside_errors_py','test_errors.py::test_each_subclass_has_a_stable_non_generic_code','test_guards.py::test_loopback_only_is_rejected','test_guards.py::test_panic_is_idempotent','test_guards.py::test_machine_attribute_set_is_known','test_order.py::test_run_cap_matches_racha_max','test_partition.py::test_candidates_are_never_color_eligible','test_render.py::test_candidates_never_green_even_when_they_meet_the_condition','test_render_cmdblock.py::test_command_line_is_four_spaces_and_dollar','test_proc_route.py::test_parse_proc_route_default_line','test_validate.py::test_validate_rejects_why_unverified_in_tier_main','test_veracity.py::test_veracity_ignores_semantic_kind','test_hypothesis.py::test_hypothesis_required_keys_are_exactly_spec_16','test_honeypot.py::test_honeypot_never_suppresses','test_topology.py::test_never_B_below_four_signals','test_interest.py::test_interest_gate_is_a_ceiling_not_a_floor');
if (-not $collected.Trim()) { Fail 'collect-only sin salida'; Head $collected };
foreach ($t in $critical) { if ($collected -match [regex]::Escape($t)) { Pass "presente $t" } else { Fail "ausente $t" } };
Section 'invariantes de codigo';
$src = @();
if (Test-Path egress) { $src = @(Get-ChildItem egress -Recurse -Filter *.py) };
if ($src.Count -eq 0) { Fail 'no hay .py bajo egress/' } else {
$h = $src | Where-Object FullName -NotMatch 'errors\.py$' | Select-String -Pattern 'EgressError\(';
if (-not $h) { Pass 'EgressError no se instancia fuera de errors.py' } else { Fail 'EgressError fuera de errors.py' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Select-String -Pattern 'time\.sleep';
if (-not $h) { Pass 'sin time.sleep' } else { Fail 'hay time.sleep' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Where-Object FullName -NotMatch 'cli\.py$' | Select-String -Pattern '\bprint\(';
if (-not $h) { Pass 'sin print fuera del CLI' } else { Fail 'hay print en egress' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Select-String -Pattern 'breakpoint\(|import pdb';
if (-not $h) { Pass 'sin breakpoint ni pdb' } else { Fail 'queda depuracion' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Select-String -Pattern 'TODO|FIXME|XXX';
if (-not $h) { Pass 'sin TODO/FIXME' } else { Fail 'hay TODO/FIXME' (($h.Path | Select-Object -Unique) -join ', ') };
$h = $src | Select-String -Pattern '^\s*(from|import)\s+tests';
if (-not $h) { Pass 'egress no importa de tests' } else { Fail 'egress importa de tests' (($h.Path | Select-Object -Unique) -join ', ') };
};
Section 'errores: una definicion, un codigo';
if (-not (Test-Path 'egress/errors.py')) { Fail 'no existe egress/errors.py' } else {
$lines = @(Get-Content 'egress/errors.py');
if ($lines -match '^\s*code\s*=\s*"E_GENERIC"') { Pass 'la base declara E_GENERIC' } else { Fail 'la base sin E_GENERIC' };
$declared = 0; $bad = @(); $codes = @();
for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^class\s+(\w+)\s*\(\s*EgressError\s*\)\s*:') { $declared++; $cls = $Matches[1]; $window = @($lines | Select-Object -Skip ($i + 1) -First 3); $hit = $window | Where-Object { $_ -match '^\s+code\s*=\s*"([^"]+)"' } | Select-Object -First 1; if (-not $hit) { $bad += "$cls sin code"; continue }; $null = $hit -match '^\s+code\s*=\s*"([^"]+)"'; $code = $Matches[1]; $codes += $code; if ($cls -cmatch '^E[^a-z]+$') { if ($code -cne $cls) { $bad += "$cls con code '$code'" } } elseif ($code -cnotmatch '^E[^a-z]+$') { $bad += "$cls con code no valido '$code'" } } };
if ($declared -ge 6) { Pass "clases de error declaradas ($declared)" } else { Fail 'faltan clases de error' "$declared" };
if (-not $bad) { Pass 'cada clase lleva code propio y valido' } else { Fail 'codes incoherentes' ($bad -join '; ') };
$dup = @($codes | Group-Object | Where-Object Count -gt 1 | ForEach-Object Name);
if (-not $dup) { Pass 'codes unicos' } else { Fail 'codes duplicados' ($dup -join ', ') };
};
Section '.claude/settings.json';
git ls-files --error-unmatch .claude/settings.json 2>$null | Out-Null;
if ($LASTEXITCODE -eq 0) { Pass 'esta trackeado' } else { Fail 'no esta trackeado' };
if (Test-Path .claude/settings.json) { $raw = Get-Content .claude/settings.json -Raw; if ($raw -match 'Edit\(\./tests/\*\*\)') { Pass 'permite editar tests' } else { Fail 'falta Edit de tests' }; if ($raw -match '\r?\n$') { Pass 'termina en salto de linea' } else { Fail 'sin salto de linea final' } } else { Fail 'no existe .claude/settings.json' };
Section 'CODEOWNERS';
if (Test-Path CODEOWNERS) { $co = Get-Content CODEOWNERS -Raw; foreach ($p in @('SPEC\.md','tickets','tests')) { if ($co -match $p) { Pass "cubre $p" } else { Fail "no cubre $p" } } } else { Fail 'no existe CODEOWNERS' };
Section 'TRACE bidireccional';
if (Test-Path TRACE.md) {
$trace = Get-Content TRACE.md -Raw -Encoding UTF8;
$spec = Get-Content SPEC.md -Raw -Encoding UTF8;
$pairs = [regex]::Matches($trace, '^\|\s*[^0-9|]*([0-9]+[0-9A-Za-z.]*)[^|]*\|\s*([0-9A-Za-z]+)\s*\|', 'Multiline');
if ($pairs.Count -eq 0) { $pairs = [regex]::Matches($trace, 'SPEC\s*[^0-9]{0,3}([0-9]+[0-9A-Za-z.]*)[^\n]*ticket\s*([0-9A-Za-z]+)', 'Multiline') };
if ($pairs.Count -eq 0) { Fail 'TRACE sin parejas reconocibles'; Head $trace 6 } else { Pass ('parejas encontradas: ' + $pairs.Count) };
foreach ($m in $pairs) { $sec = $m.Groups[1].Value; $tid = $m.Groups[2].Value; if ($spec -match ('[^0-9]' + [regex]::Escape($sec) + '(?![0-9A-Za-z.])')) { Pass "seccion existe $sec" } else { Fail "seccion inexistente $sec" }; if (Get-ChildItem -Path . -Filter "*$tid*.md" -Recurse -ErrorAction SilentlyContinue) { Pass "ticket existe $tid" } else { Fail "ticket inexistente $tid" } };
foreach ($tf in Get-ChildItem -Path . -Filter 'ticket*.md' -Recurse -ErrorAction SilentlyContinue) { $id = ($tf.BaseName -replace '^ticket',''); $refs = [regex]::Matches((Get-Content $tf.FullName -Raw -Encoding UTF8), '^SPEC:\s*(.+)$', 'Multiline'); foreach ($r2 in $refs) { foreach ($tok in ($r2.Groups[1].Value -split ',')) { $tok = ($tok.Trim() -replace '[^0-9A-Za-z.]',''); if (-not $tok) { continue }; $pat = '^\|\s*[^0-9|]*' + [regex]::Escape($tok) + '(?![0-9A-Za-z.])[^|]*\|\s*' + [regex]::Escape($id) + '\s*\|'; if ([regex]::Matches($trace, $pat, 'Multiline').Count -gt 0) { Pass "TRACE recoge $tok de $id" } else { Fail "TRACE sin pareja para $tok de $id" } } } };
} else { Fail 'no existe TRACE.md' };
Section 'CLI (si ya existe)';
if (Test-Path egress/cli.py) { $u = 'https' + '://' + 'dmz' + '.example'; & $py @pyPre -m egress.cli --help 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { Pass 'help sale con 0' } else { Fail 'help no sale con 0' }; $js = (& $py @pyPre -m egress.cli $u --format json 2>$null | Out-String); $js | & $py @pyPre -c "import sys,json; json.loads(sys.stdin.read())" 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { Pass 'json parseable' } else { Fail 'json no parseable' } } else { Write-Host '  (sin cli.py todavia, se salta)' -ForegroundColor DarkGray };
Write-Host '';
if ($script:fails.Count -eq 0) { Write-Host "OK - $($script:checks) comprobaciones" -ForegroundColor Green; if ($log) { Stop-Transcript | Out-Null }; exit 0 };
Write-Host "FALLAN $($script:fails.Count) de $($script:checks):" -ForegroundColor Red;
$script:fails | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red };
if ($log) { Write-Host "transcripcion: $log" -ForegroundColor DarkGray; Stop-Transcript | Out-Null };
exit 1;
