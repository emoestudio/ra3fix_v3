param(
    [string]$Label = "baseline_v430",
    [string]$Scenario = "scenario_g",
    [ValidateSet(0,1)][int]$AStarOpt = 1,
    [ValidateSet(0,1,2)][int]$PfOverlapOpt = 1,
    [string]$MapPattern = "*v2.0__mix*",
    [switch]$DeployFromRepo,
    [ValidateSet(0,1)][int]$PfStrategyPoolOpt = 1,
    [ValidateSet(0,1)][int]$PathBackoff = 0
)
$ErrorActionPreference = 'Stop'
$S = "$env:USERPROFILE\.agents\skills\winrm-remote-toolkit\scripts"
$sess = & "$S\cred-session.ps1" -MachineName TS-ASTATION

try {
    Copy-Item -Path "$PSScriptRoot\phase4c_repro.py" -Destination "C:\Temp\phase4c_repro.py" -ToSession $sess -Force

    $expectedDllHash = ""
    if ($DeployFromRepo.IsPresent) {
        $localDll = Join-Path (Split-Path -Parent $PSScriptRoot) "d3d9.dll"
        if (-not (Test-Path $localDll)) {
            throw "DeployFromRepo requested, but local DLL not found: $localDll"
        }
        $expectedDllHash = (Get-FileHash $localDll -Algorithm SHA256).Hash
        Copy-Item -Path $localDll -Destination "C:\Temp\ra3fix_deploy_d3d9.dll" -ToSession $sess -Force
    }

    Invoke-Command -Session $sess -ArgumentList $Label, $Scenario, $AStarOpt, $PfOverlapOpt, $PfStrategyPoolOpt, $PathBackoff, $MapPattern, ($DeployFromRepo.IsPresent), $expectedDllHash -ScriptBlock {
        param($lbl, $scen, $astar, $pfovl, $pfpool, $pfbackoff, $mapPat, $deploy, $expHash)
        $ErrorActionPreference = 'Stop'

        $gameExePath = 'C:\Games\Red Alert 3\Data\ra3_1.12.game'
        $existing = @(Get-Process -Name 'ra3_1.12.game' -ErrorAction SilentlyContinue)
        if ($existing.Count -gt 0) {
            $pids = ($existing | ForEach-Object { $_.Id }) -join ', '
            throw "ra3_1.12.game is already running (PID: $pids); aborting to avoid killing an unrelated session"
        }

        if ($deploy) {
            Copy-Item 'C:\Temp\ra3fix_deploy_d3d9.dll' 'C:\Games\Red Alert 3\Data\d3d9.dll' -Force
            $deployedHash = (Get-FileHash 'C:\Games\Red Alert 3\Data\d3d9.dll' -Algorithm SHA256).Hash
            if ($expHash -and ($deployedHash -ne $expHash)) {
                throw "Deployed DLL SHA256 mismatch: expected=$expHash actual=$deployedHash"
            }
        }

        $ini = 'C:\Games\Red Alert 3\Data\RA3Fix.ini'
        $skPath = 'C:\Users\AStation\AppData\Roaming\Red Alert 3\Profiles\always2666\Skirmish.ini'
        $hadIni = Test-Path $ini
        if (-not $hadIni) { throw "RA3Fix.ini not found: $ini" }
        [byte[]]$origIniBytes = [IO.File]::ReadAllBytes($ini)
        $origIniHash  = (Get-FileHash $ini -Algorithm SHA256).Hash
        $hadSk        = Test-Path $skPath
        [byte[]]$origSkBytes = $null
        $origSkHash   = $null
        if ($hadSk) {
            $origSkBytes = [IO.File]::ReadAllBytes($skPath)
            $origSkHash  = (Get-FileHash $skPath -Algorithm SHA256).Hash
        }

        $launchedPid = $null
        $launchedStart = $null
        $restoreErrors = New-Object System.Collections.Generic.List[string]

        try {
            $t = [Text.Encoding]::UTF8.GetString($origIniBytes)
            $t = $t -replace '(?m)^PerfLog\s*=\s*\d+','PerfLog=1' `
                    -replace '(?m)^LuaBench\s*=\s*\d+','LuaBench=1' `
                    -replace '(?m)^AptCli\s*=\s*\d+','AptCli=1'
            if ($t -match '(?m)^AStarOpt\s*=') {
                $t = $t -replace '(?m)^AStarOpt\s*=\s*\d+',"AStarOpt=$astar"
            } else {
                $t = $t.TrimEnd() + "`r`nAStarOpt=$astar`r`n"
            }
            if ($t -match '(?m)^PfOverlapOpt\s*=') {
                $t = $t -replace '(?m)^PfOverlapOpt\s*=\s*\d+',"PfOverlapOpt=$pfovl"
            } else {
                $t = $t.TrimEnd() + "`r`nPfOverlapOpt=$pfovl`r`n"
            }
            if ($t -match '(?m)^PfStrategyPoolOpt\s*=') {
                $t = $t -replace '(?m)^PfStrategyPoolOpt\s*=\s*\d+',"PfStrategyPoolOpt=$pfpool"
            } else {
                $t = $t.TrimEnd() + "`r`nPfStrategyPoolOpt=$pfpool`r`n"
            }
            if ($t -match '(?m)^PathBackoff\s*=') {
                $t = $t -replace '(?m)^PathBackoff\s*=\s*\d+',"PathBackoff=$pfbackoff"
            } else {
                $t = $t.TrimEnd() + "`r`nPathBackoff=$pfbackoff`r`n"
            }
            [IO.File]::WriteAllText($ini, $t, (New-Object System.Text.UTF8Encoding $false))

            $hash = (Get-FileHash 'C:\Games\Red Alert 3\Data\d3d9.dll' -Algorithm SHA256).Hash
            Write-Host "=== BENCH [$lbl] scen=$scen AStarOpt=$astar PfOverlapOpt=$pfovl PfStrategyPoolOpt=$pfpool PathBackoff=$pfbackoff DLL SHA256: $hash ==="

            # Locate the target 6P benchmark map deterministically and generate matching Rts:GameInfo + Rts:Map
            $mapsRoot = 'C:\Users\AStation\AppData\Roaming\Red Alert 3\Maps'
            $mapDir = Get-ChildItem $mapsRoot -Directory |
                Where-Object { ($_.Name -like $mapPat) -and (Test-Path (Join-Path $_.FullName "$($_.Name).map")) } |
                Sort-Object Name | Select-Object -First 1
            if (-not $mapDir) { throw "Target 6P map matching '$mapPat' not found under $mapsRoot" }
            $mapName = $mapDir.Name
            $mapFileLower = (Join-Path $mapDir.FullName "$mapName.map").ToLowerInvariant()
            $encBytes = [Text.Encoding]::UTF8.GetBytes($mapFileLower)
            $sb = New-Object System.Text.StringBuilder
            foreach ($b in $encBytes) {
                if (($b -ge 0x30 -and $b -le 0x39) -or ($b -ge 0x61 -and $b -le 0x7A)) {
                    [void]$sb.Append([char]$b)
                } else {
                    [void]$sb.AppendFormat('_{0:X2}', $b)
                }
            }
            $l1 = "Rts:GameInfo = M=085data/maps/internal/$mapName;MC=0;MS=0;SD=-519467076;GSID=41BB;GT=0;PC=-1;RU=1 100 10000 0 0 10 0 1 0 -1 0 -1 -1 1 EXTCOR 1.0 -1.0 0 0 0 ;S=Halways2666,0,0,TF,-1,9,-1,0,0,1,-1,:CM,-1,4,-1,0,0,-1:CM,-1,2,-1,0,0,-1:CM,-1,8,-1,0,0,-1:CM,-1,9,-1,0,0,-1:CM,-1,2,-1,1,0,-1:X:X:;"
            $l2 = "Rts:Map = $($sb.ToString())"
            [IO.File]::WriteAllText($skPath, "$l1`r`n$l2`r`n", (New-Object System.Text.UTF8Encoding $false))

            # Ensure CoronaLauncher is running
            $clProc = Get-Process -Name 'CoronaLauncher' -ErrorAction SilentlyContinue
            if (-not $clProc) {
                Start-ScheduledTask -TaskName 'RA3_StartCL'
                Start-Sleep -Seconds 10
            }

            $launchWindowStart = Get-Date
            Start-ScheduledTask -TaskName 'RA3_UIA_Launch'
            Start-Sleep -Seconds 34
            $candidates = @(Get-Process -Name 'ra3_1.12.game' -ErrorAction SilentlyContinue | Where-Object {
                ($_.StartTime -ge $launchWindowStart) -and ($_.Path -ieq $gameExePath)
            })
            if ($candidates.Count -ne 1) {
                throw "Expected exactly 1 newly launched ra3_1.12.game from '$gameExePath', found $($candidates.Count)"
            }
            $launchedPid   = $candidates[0].Id
            $launchedStart = $candidates[0].StartTime
            Write-Host "Launched PID=$launchedPid StartTime=$($launchedStart.ToString('o'))"

            $cmds = @(
                'CallGameFunction|%SetGameSetupMode?Mode=Skirmish',
                'SLEEP 2500',
                'CallGameFunction|%SetPlayerTemplate?Slot=0|Template=2',
                'CallGameFunction|%SetTeam?Slot=0|Team=0',
                'CallGameFunction|%SetPlayerStatus?Slot=1|Status=4',
                'CallGameFunction|%SetPlayerTemplate?Slot=1|Template=4',
                'CallGameFunction|%SetTeam?Slot=1|Team=0',
                'CallGameFunction|%SetPlayerStatus?Slot=2|Status=4',
                'CallGameFunction|%SetPlayerTemplate?Slot=2|Template=2',
                'CallGameFunction|%SetTeam?Slot=2|Team=0',
                'CallGameFunction|%SetPlayerStatus?Slot=3|Status=4',
                'CallGameFunction|%SetPlayerTemplate?Slot=3|Template=8',
                'CallGameFunction|%SetTeam?Slot=3|Team=0',
                'CallGameFunction|%SetPlayerStatus?Slot=4|Status=4',
                'CallGameFunction|%SetPlayerTemplate?Slot=4|Template=9',
                'CallGameFunction|%SetTeam?Slot=4|Team=0',
                'CallGameFunction|%SetPlayerStatus?Slot=5|Status=4',
                'CallGameFunction|%SetPlayerTemplate?Slot=5|Template=2',
                'CallGameFunction|%SetTeam?Slot=5|Team=1',
                'SLEEP 800',
                'CallGameFunction|%StartGame'
            ) -join "`r`n"
            [IO.File]::WriteAllText('C:\Games\Red Alert 3\Data\RA3Apt_cmd.txt', $cmds + "`r`n", [Text.Encoding]::ASCII)
            Start-Sleep -Seconds 22

            Write-Host "=== RUNNING $scen (PID=$launchedPid) ==="
            py -3 C:\Temp\phase4c_repro.py $scen --pid $launchedPid
            if ($LASTEXITCODE -ne 0) {
                throw "phase4c_repro.py failed with exit code $LASTEXITCODE"
            }

            Write-Host "=== PERF CSV TAIL 10 ==="
            Get-Content 'C:\Games\Red Alert 3\Data\RA3Fix_perf.csv' -Tail 10
            Write-Host "=== RA3Fix.log TAIL 15 ==="
            Get-Content 'C:\Games\Red Alert 3\Data\RA3Fix.log' -Tail 15
        } finally {
            if ($launchedPid -and $launchedStart) {
                try {
                    $live = Get-Process -Id $launchedPid -ErrorAction SilentlyContinue
                    if ($live -and ($live.StartTime -eq $launchedStart) -and ($live.Path -ieq $gameExePath)) {
                        Stop-Process -Id $launchedPid -Force -ErrorAction Stop
                    }
                } catch {
                    $restoreErrors.Add("Stop-Process PID=${launchedPid}: $($_.Exception.Message)")
                }
            }
            try {
                [IO.File]::WriteAllBytes($ini, $origIniBytes)
                $restoredIniHash = (Get-FileHash $ini -Algorithm SHA256).Hash
                if ($restoredIniHash -ne $origIniHash) {
                    $restoreErrors.Add("RA3Fix.ini restore SHA256 mismatch")
                }
            } catch {
                $restoreErrors.Add("RA3Fix.ini restore: $($_.Exception.Message)")
            }
            try {
                if ($hadSk) {
                    [IO.File]::WriteAllBytes($skPath, $origSkBytes)
                    $restoredSkHash = (Get-FileHash $skPath -Algorithm SHA256).Hash
                    if ($restoredSkHash -ne $origSkHash) {
                        $restoreErrors.Add("Skirmish.ini restore SHA256 mismatch")
                    }
                } elseif (Test-Path $skPath) {
                    Remove-Item -Path $skPath -Force -ErrorAction Stop
                }
            } catch {
                $restoreErrors.Add("Skirmish.ini restore: $($_.Exception.Message)")
            }
            if ($restoreErrors.Count -gt 0) {
                throw ("Cleanup/restore errors: " + ($restoreErrors -join "; "))
            }
        }
    }
} finally {
    Remove-PSSession $sess
}
