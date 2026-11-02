<#
.SYNOPSIS
  Vykdo ATT&CK technikas per Invoke-AtomicRedTeam ir įrašo etaloninį žymėjimą (ground truth).

.DESCRIPTION
  RQ2 protokolas: vienas ground truth intervalas = vienas atomic testas.
   1. Paruošimas: visų testų prerekvizitai (-GetPrereqs) ir jų patikra (-CheckPrereqs)
      atliekami PRIEŠ matuojamą langą, tada laukiama -SettleMinutes. Prerekvizitų
      parsiuntimai (powershell.exe -> GitHub) kitaip patektų į intervalą ir sukeltų
      win_lolbin_network / win_suspicious_powershell alertus, kurių sukėlė ne pats testas.
   2. Kiekvienas Windows testas vykdomas atskirai (-TestGuids) su savo [start, end]
      intervalu ir savo Attire žurnalu; cleanup — po intervalo pabaigos.
   3. Agregacinių taisyklių technikos (4625 serijos, discovery) atskiriamos
      -BurstGapSeconds pauzėmis: taisyklės 5 min langas sumuotų gretimų testų įvykius.
      Discovery (T1087.001 + T1033) vykdoma kaip vienas scenarijus: win_discovery_burst
      atpažįsta komandų seriją (>= 4 procesai), ne pavienę komandą, ir abiem technikoms
      kelia tą patį alertą, tad atskirai jų įvertinti negalima.
   4. T1070.001 (žurnalo valymas) vykdoma paskutinė: išvalius Security žurnalą dingtų
      dar neišsiųsti ankstesnių testų įvykiai.
   5. Pabaigoje eksportuojami Defender aptikimai (Get-MpThreatDetection): testas, kurį
      Defender sustabdė, vertinime atskiriamas nuo detektoriaus praleisto testo.

  -ExcludeFile: iš anksto (prieš paleidimą) užfiksuoti šioje aplinkoje netaikytini testai,
  pvz. reikalaujantys AD domeno. Viena GUID eilutėje, po jos "# priežastis". Jie nevykdomi
  ir įrašomi į excluded-<runId>.json (ataskaitos lentelei).

  Išvestis (-OutDir): ground_truth-<runId>.json, defender-<runId>.json,
  excluded-<runId>.json, attire-<runId>\<technika>-<nr>.json.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File run-atomics.ps1 -OutDir C:\lab-results
  powershell -ExecutionPolicy Bypass -File run-atomics.ps1 -TechniqueFile techniques.txt -ExcludeFile exclude.txt
#>
[CmdletBinding()]
param(
    [string]$TechniqueFile,
    [string]$ExcludeFile,
    [string]$OutDir = "C:\lab-results",
    [string]$AtomicsPath = "$env:HOMEDRIVE\AtomicRedTeam\atomics",
    [ValidateRange(0, 120)][int]$SettleMinutes = 10,
    [ValidateRange(0, 3600)][int]$MinGapSeconds = 20,
    [ValidateRange(0, 3600)][int]$MaxGapSeconds = 90,
    [ValidateRange(0, 3600)][int]$BurstGapSeconds = 330,
    # Tik sudaryti planą (plan-<runId>.json: intervalai, testai, išimtys) ir nieko nevykdyti -
    # planą verta užfiksuoti (commit) prieš vertinamą paleidimą.
    [switch]$PlanOnly
)
$ErrorActionPreference = "Continue"
$runStartedLocal = Get-Date

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Paleiskite kaip administratorius: daug testų (ir žurnalo valymas) to reikalauja."
}

# Invoke-AtomicRedTeam dažnai nėra modulių kelyje: Install-AtomicRedTeam -getAtomics jį
# įdiegia į C:\AtomicRedTeam. Bandome modulių kelią, tada numatytą diegimo vietą.
$artModule = "Invoke-AtomicRedTeam"
if (-not (Get-Module -ListAvailable -Name $artModule)) {
    $psd1 = "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1"
    if (Test-Path $psd1) { $artModule = $psd1 }
    else { throw "Invoke-AtomicRedTeam nerastas (nei modulių kelyje, nei $psd1). Paleiskite provision.ps1." }
}
Import-Module $artModule -Force -ErrorAction Stop
if (-not (Test-Path $AtomicsPath)) { throw "Atomics aplankas nerastas: $AtomicsPath" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# atomic-red-team kartais perkelia testą po kito ID. Windows įvykių žurnalo valymas
# (wevtutil cl, Event 1102) po ATT&CK v19 migracijos master'yje nebėra po T1070.001,
# o po T1685.005. Vykdome perkeltą atomic, bet etaloniniame žymėjime (ir attack_catalog.py)
# paliekame T1070.001 - detektoriaus win_audit_log_cleared alertas naudoja tą ID, kad
# per-technika recall sutaptų. Jei ID vėl pasikeis, pataisykite tik šią lentelę.
$ExecuteAs = @{ "T1070.001" = "T1685.005" }
# Technikos, kurias vertina agregacinės (5 min lango) taisyklės: aplink jas -BurstGapSeconds.
$BurstTechniques = @("T1110", "T1110.001", "T1110.003", "T1087.001", "T1033")
# Scenarijai: technikos, kurių testai vykdomi iš eilės kaip vienas intervalas.
$Scenarios = [ordered]@{ "discovery-phase" = @("T1087.001", "T1033") }
# Vykdoma paskutinės (išvalo žurnalus).
$RunLast = @("T1070.001")

# Numatytas rinkinys (windows_rules.py + attack_catalog LAB_TECHNIQUE_SET). T1110.003 Windows
# atomics beveik visi reikalauja AD domeno, todėl purškimas tikrinamas iš Kali (lab/kali).
$techniques = if ($TechniqueFile) {
    @(Get-Content $TechniqueFile | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ })
} else {
    @("T1110.001", "T1136.001", "T1098", "T1059.001", "T1087.001", "T1033",
      "T1105", "T1547.001", "T1053.005", "T1003.001", "T1070.001")
}
$techniques = @($techniques | Where-Object { $_ -notin $RunLast }) + @($techniques | Where-Object { $_ -in $RunLast })

# Iš anksto nuspręsti netaikytini testai: "<guid>  # priežastis".
$excludedGuids = @{}
if ($ExcludeFile) {
    foreach ($line in Get-Content $ExcludeFile) {
        if ($line -match '^\s*([0-9a-fA-F]{8}-[0-9a-fA-F-]{27})\s*(?:#\s*(.*))?$') {
            $excludedGuids[$Matches[1].ToLower()] = "$($Matches[2])".Trim()
        }
    }
}

function Get-AtomicYaml {
    param([string]$Tech)
    $exec = if ($ExecuteAs.ContainsKey($Tech)) { $ExecuteAs[$Tech] } else { $Tech }
    Join-Path $AtomicsPath "$exec\$exec.yaml"
}

# Technikos Windows testai: numeris (eilė YAML faile), GUID, pavadinimas.
function Get-WindowsTests {
    param([string]$Tech)
    $exec = if ($ExecuteAs.ContainsKey($Tech)) { $ExecuteAs[$Tech] } else { $Tech }
    $yaml = Get-AtomicYaml $Tech
    if (-not (Test-Path $yaml)) { return }
    $definition = Get-AtomicTechnique -Path $yaml
    $number = 0
    foreach ($test in $definition.atomic_tests) {
        $number++
        if ($test.supported_platforms -contains "windows") {
            [pscustomobject]@{ technique = $Tech; exec = $exec; number = $number
                               guid = [string]$test.auto_generated_guid; name = [string]$test.name }
        }
    }
}

# Vykdymo vienetai: pavienis testas arba scenarijus.
$testsByTech = @{}
$excludedTests = @()
foreach ($tech in $techniques) {
    $yaml = Get-AtomicYaml $tech
    if (-not (Test-Path $yaml)) {
        # Aplankas yra, o YAML nėra: Defender jį pašalino (pvz. T1059.001.yaml -> Trojan:Win32/Cloxer).
        # Technika kitaip tyliai iškristų iš paleidimo - įrašome kaip išimtį su priežastimi.
        $reason = if (Test-Path (Split-Path $yaml)) { "atomic YAML nerastas, nors aplankas yra - tikriausiai Defender karantinas" }
                  else { "nėra atomics aplanko $(Split-Path $yaml -Leaf)" }
        Write-Warning "${tech}: $reason ($yaml)."
        $excludedTests += [pscustomobject]@{ technique = $tech; test_number = $null; test_guid = $null
                                             test_name = $null; reason = $reason }
        continue
    }
    $all = @(Get-WindowsTests $tech)
    if ($all.Count -eq 0) {
        Write-Warning "${tech}: nėra Windows testų - praleidžiama (be ground truth intervalo)."
        continue
    }
    $keep = @()
    foreach ($test in $all) {
        $guid = $test.guid.ToLower()
        if ($excludedGuids.ContainsKey($guid)) {
            $excludedTests += [pscustomobject]@{ technique = $tech; test_number = $test.number
                                                 test_guid = $test.guid; test_name = $test.name
                                                 reason = $excludedGuids[$guid] }
        } else { $keep += $test }
    }
    if ($keep.Count) { $testsByTech[$tech] = $keep }
}

$scenarioOf = @{}
foreach ($name in $Scenarios.Keys) { foreach ($tech in $Scenarios[$name]) { $scenarioOf[$tech] = $name } }
$units = @()
$scenariosQueued = @{}
foreach ($tech in $techniques) {
    if (-not $testsByTech.ContainsKey($tech)) { continue }
    if ($scenarioOf.ContainsKey($tech)) {
        $scenario = $scenarioOf[$tech]
        if ($scenariosQueued.ContainsKey($scenario)) { continue }
        $scenariosQueued[$scenario] = $true
        $members = @($Scenarios[$scenario] | Where-Object { $testsByTech.ContainsKey($_) })
        $units += [pscustomobject]@{ name = "$scenario ($($members -join '+'))"; techniques = $members
                                     tests = @($members | ForEach-Object { $testsByTech[$_] })
                                     single = $null; burst = $true }
    } else {
        foreach ($test in $testsByTech[$tech]) {
            $units += [pscustomobject]@{ name = "$tech #$($test.number): $($test.name)"; techniques = @($tech)
                                         tests = @($test); single = $test
                                         burst = ($tech -in $BurstTechniques) }
        }
    }
}
if ($units.Count -eq 0) { throw "Nėra vykdytinų testų." }

$runId = Get-Date -Format "yyyyMMdd-HHmmss"
$allTests = @($units | ForEach-Object { $_.tests })
if ($excludedTests.Count) {
    ConvertTo-Json -InputObject @($excludedTests) -Depth 3 |
        Set-Content -Encoding UTF8 (Join-Path $OutDir "excluded-$runId.json")
}

if ($PlanOnly) {
    $gapTotal = 0
    $meanGap = [int](($MinGapSeconds + [Math]::Max($MinGapSeconds, $MaxGapSeconds)) / 2)
    for ($i = 0; $i -lt $units.Count - 1; $i++) {
        $gapTotal += $(if ($units[$i].burst -or $units[$i + 1].burst) { $BurstGapSeconds } else { $meanGap })
    }
    $plan = [ordered]@{
        techniques = $techniques; settle_minutes = $SettleMinutes
        estimated_wait_minutes = [Math]::Round($SettleMinutes + $gapTotal / 60, 1)
        units = @($units | ForEach-Object {
            [ordered]@{ name = $_.name; techniques = @($_.techniques); burst = $_.burst
                        tests = @($_.tests | ForEach-Object { [ordered]@{ technique = $_.technique; exec = $_.exec
                                                                          number = $_.number; guid = $_.guid; name = $_.name } }) }
        })
        excluded = @($excludedTests)
    }
    $planPath = Join-Path $OutDir "plan-$runId.json"
    ConvertTo-Json -InputObject $plan -Depth 6 | Set-Content -Encoding UTF8 $planPath
    $units | ForEach-Object { "{0,-6} {1}" -f $(if ($_.burst) { "burst" } else { "" }), $_.name }
    Write-Host "`n$($units.Count) intervalai, $($allTests.Count) testai, $($excludedTests.Count) išimtys; pauzės ~$($plan.estimated_wait_minutes) min -> $planPath" -ForegroundColor Green
    return
}

$gtPath = Join-Path $OutDir "ground_truth-$runId.json"
$attireDir = Join-Path $OutDir "attire-$runId"
New-Item -ItemType Directory -Force -Path $attireDir | Out-Null

# --- 1. Paruošimas (už matuojamo lango ribų) -------------------------------------------
Write-Host "== 1. Prerekvizitai: $($allTests.Count) testai, $($units.Count) intervalai ==" -ForegroundColor Cyan
$prereqs = @{}
foreach ($test in $allTests) {
    Invoke-AtomicTest $test.exec -TestGuids $test.guid -PathToAtomicsFolder $AtomicsPath `
        -GetPrereqs -ErrorAction SilentlyContinue | Out-Null
    $check = Invoke-AtomicTest $test.exec -TestGuids $test.guid -PathToAtomicsFolder $AtomicsPath `
        -CheckPrereqs -ErrorAction SilentlyContinue 6>&1 | Out-String
    $prereqs[$test.guid] = if ($check -match 'Prerequisites not met') { "not_met" }
                           elseif ($check -match 'Prerequisites met') { "met" } else { "unknown" }
}
$notMet = @($allTests | Where-Object { $prereqs[$_.guid] -eq "not_met" })
if ($notMet.Count) {
    Write-Warning "Prerekvizitai neįvykdyti ($($notMet.Count)): $(($notMet | ForEach-Object { "$($_.technique)#$($_.number)" }) -join ', ')"
}
if ($SettleMinutes -gt 0) {
    Write-Host "Laukiama $SettleMinutes min, kad paruošimo veikla išeitų iš detektoriaus 5 min lango..." -ForegroundColor Yellow
    Start-Sleep -Seconds ($SettleMinutes * 60)
}

# --- 2. Matuojami testai --------------------------------------------------------------
$ground = @()
for ($i = 0; $i -lt $units.Count; $i++) {
    $unit = $units[$i]
    Write-Host "== [$($i + 1)/$($units.Count)] $($unit.name) ==" -ForegroundColor Cyan
    $start = (Get-Date).ToUniversalTime()
    foreach ($test in $unit.tests) {
        $log = Join-Path $attireDir ("{0}-{1}.json" -f $test.exec, $test.number)
        try {
            Invoke-AtomicTest $test.exec -TestGuids $test.guid -PathToAtomicsFolder $AtomicsPath `
                -LoggingModule "Attire-ExecutionLogger" -ExecutionLogPath $log -ErrorAction Continue
        } catch { Write-Warning "$($test.technique) #$($test.number) klaida: $_" }
    }
    $end = (Get-Date).ToUniversalTime()
    foreach ($test in $unit.tests) {
        Invoke-AtomicTest $test.exec -TestGuids $test.guid -PathToAtomicsFolder $AtomicsPath `
            -Cleanup -ErrorAction SilentlyContinue | Out-Null
    }

    $record = [ordered]@{ technique = $unit.techniques[0]; techniques = @($unit.techniques)
                          name = $unit.name; start = $start.ToString("o"); end = $end.ToString("o")
                          host = $env:COMPUTERNAME }
    if ($unit.single) {
        $record.test_number = $unit.single.number
        $record.test_guid = $unit.single.guid
        $record.test_name = $unit.single.name
        $record.prereqs = $prereqs[$unit.single.guid]
    } else {
        # Scenarijus vertinamas, jei bent vieno jo testo prerekvizitai įvykdyti.
        $states = @($unit.tests | ForEach-Object { $prereqs[$_.guid] })
        $record.prereqs = if ($states -contains "met") { "met" } elseif ($states -contains "unknown") { "unknown" } else { "not_met" }
        $record.test_guids = @($unit.tests | ForEach-Object { $_.guid })
    }
    $ground += [pscustomobject]$record
    # Įrašome po KIEKVIENO intervalo - nutrūkus sesijai neprarandame viso paleidimo.
    ConvertTo-Json -InputObject @($ground) -Depth 4 | Set-Content -Encoding UTF8 $gtPath

    if ($i -lt $units.Count - 1) {
        $gap = if ($unit.burst -or $units[$i + 1].burst) { $BurstGapSeconds }
               elseif ($MaxGapSeconds -gt $MinGapSeconds) { Get-Random -Minimum $MinGapSeconds -Maximum $MaxGapSeconds }
               else { $MinGapSeconds }
        Start-Sleep -Seconds $gap
    }
}

# --- 3. Defender aptikimai (žymėjimui, ne detektoriui) -------------------------------------
$defenderPath = Join-Path $OutDir "defender-$runId.json"
try {
    $threatNames = @{}
    Get-MpThreat -ErrorAction Stop | ForEach-Object { $threatNames[[string]$_.ThreatID] = $_.ThreatName }
    $detections = @(Get-MpThreatDetection -ErrorAction Stop |
        Where-Object { $_.InitialDetectionTime -ge $runStartedLocal } |
        ForEach-Object {
            [pscustomobject]@{
                detection_time = $_.InitialDetectionTime.ToUniversalTime().ToString("o")
                host           = $env:COMPUTERNAME
                threat         = $threatNames[[string]$_.ThreatID]
                threat_id      = [string]$_.ThreatID
                process        = [string]$_.ProcessName
                resources      = @($_.Resources | ForEach-Object { [string]$_ })
                action_success = [bool]$_.ActionSuccess
            }
        })
    ConvertTo-Json -InputObject $detections -Depth 4 | Set-Content -Encoding UTF8 $defenderPath
    Write-Host "Defender aptikimai: $($detections.Count) -> $defenderPath" -ForegroundColor Green
} catch {
    Write-Warning "Defender aptikimų eksportuoti nepavyko: $_ (vertinime Defender stulpelis bus tuščias)"
}

Write-Host "`nGround truth: $gtPath" -ForegroundColor Green
Write-Host "Attire:       $attireDir" -ForegroundColor Green
Write-Host "Perkelkite ground_truth-$runId.json ir defender-$runId.json į kolektorių ir paleiskite lab/collect_ground_truth.py" -ForegroundColor Yellow
