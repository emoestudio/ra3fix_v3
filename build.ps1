$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [Text.Encoding]::GetEncoding(936)
$msvc = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207"
$sdkV = "10.0.26100.0"
$sdk  = "C:\Program Files (x86)\Windows Kits\10"

$env:PATH    = "$msvc\bin\Hostx86\x86;$sdk\bin\$sdkV\x86"
$env:INCLUDE = "$msvc\include;$sdk\include\$sdkV\ucrt;$sdk\include\$sdkV\um;$sdk\include\$sdkV\shared;$sdk\include\$sdkV\winrt"
$env:LIB     = "$msvc\lib\x86;$sdk\lib\$sdkV\ucrt\x86;$sdk\lib\$sdkV\um\x86"

Set-Location $PSScriptRoot
$outBytes = & "$msvc\bin\Hostx86\x86\cl.exe" /nologo /O2 /MT /LD d3d9proxy.cpp /link /DEF:d3d9.def /OUT:d3d9.dll /nologo user32.lib 2>&1
$text = ($outBytes | ForEach-Object { $_.ToString() }) -join "`n"
[IO.File]::WriteAllText("$PSScriptRoot\build_out.txt", $text, [Text.Encoding]::UTF8)
$text
"--- exit code: $LASTEXITCODE ---"
if (Test-Path "$PSScriptRoot\d3d9.dll") { Get-Item "$PSScriptRoot\d3d9.dll" | Select-Object Name, Length, LastWriteTime | Format-List }
