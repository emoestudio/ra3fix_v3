$ErrorActionPreference = "Stop"
$origConsoleEnc = $null
try {
    $origConsoleEnc = [Console]::OutputEncoding
    [Console]::OutputEncoding = [Text.Encoding]::GetEncoding(936)
} catch {}

try {
$msvcDir = Get-ChildItem "C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*" -Directory -ErrorAction SilentlyContinue |
    Where-Object {
        ($_.Name -match '^\d+(\.\d+){1,3}$') -and
        (Test-Path (Join-Path $_.FullName "bin\Hostx86\x86\cl.exe")) -and
        (Test-Path (Join-Path $_.FullName "bin\Hostx86\x86\link.exe")) -and
        (Test-Path (Join-Path $_.FullName "include\vcruntime.h")) -and
        (Test-Path (Join-Path $_.FullName "lib\x86\libcmt.lib"))
    } |
    Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
if (-not $msvcDir) { throw "MSVC x86 toolchain (cl.exe/link.exe/include/lib) not found under Visual Studio" }
$msvc = $msvcDir.FullName

$sdk = "C:\Program Files (x86)\Windows Kits\10"
$sdkDir = Get-ChildItem "$sdk\Include\10.*" -Directory -ErrorAction SilentlyContinue |
    Where-Object {
        ($_.Name -match '^\d+(\.\d+){1,3}$') -and
        (Test-Path (Join-Path $_.FullName "um\windows.h")) -and
        (Test-Path (Join-Path $_.FullName "ucrt\stdio.h")) -and
        (Test-Path (Join-Path $sdk "Lib\$($_.Name)\um\x86\user32.lib")) -and
        (Test-Path (Join-Path $sdk "Lib\$($_.Name)\ucrt\x86\libucrt.lib"))
    } |
    Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
if (-not $sdkDir) { throw "Windows 10/11 SDK (um/ucrt headers & x86 libs) not found under $sdk" }
$sdkV = $sdkDir.Name

$origPath    = $env:PATH
$origInclude = $env:INCLUDE
$origLib     = $env:LIB
Push-Location $PSScriptRoot
try {
    $env:PATH    = "$msvc\bin\Hostx86\x86;$sdk\bin\$sdkV\x86;$origPath"
    $env:INCLUDE = "$msvc\include;$sdk\include\$sdkV\ucrt;$sdk\include\$sdkV\um;$sdk\include\$sdkV\shared;$sdk\include\$sdkV\winrt"
    $env:LIB     = "$msvc\lib\x86;$sdk\lib\$sdkV\ucrt\x86;$sdk\lib\$sdkV\um\x86"

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $outLines = & "$msvc\bin\Hostx86\x86\cl.exe" /nologo /O2 /MT /LD d3d9proxy.cpp /link /DEF:d3d9.def /OUT:d3d9.dll /nologo user32.lib 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }

    $text = ($outLines | ForEach-Object { $_.ToString() }) -join "`n"
    [IO.File]::WriteAllText("$PSScriptRoot\build_out.txt", $text, [Text.Encoding]::UTF8)
    $text
    "--- exit code: $exitCode (MSVC=$($msvcDir.Name), SDK=$sdkV) ---"
    if ($exitCode -ne 0) {
        throw "Build failed: cl.exe exited with code $exitCode"
    }
    if (-not (Test-Path "$PSScriptRoot\d3d9.dll")) {
        throw "Build succeeded with exit code 0, but d3d9.dll was not produced"
    }
    Get-Item "$PSScriptRoot\d3d9.dll" | Select-Object Name, Length, LastWriteTime | Format-List
} finally {
    Pop-Location
    $env:PATH    = $origPath
    $env:INCLUDE = $origInclude
    $env:LIB     = $origLib
}
} finally {
    if ($null -ne $origConsoleEnc) {
        try { [Console]::OutputEncoding = $origConsoleEnc } catch {}
    }
}
