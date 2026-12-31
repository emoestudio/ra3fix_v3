@echo off
setlocal
if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" (
    call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" x86
) else (
    call "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" x86
)
if errorlevel 1 exit /b 1
cl /nologo /O2 /MT /LD d3d9proxy.cpp /Fe:d3d9.dll /link /DEF:d3d9.def /MAP:d3d9.map /nologo user32.lib ws2_32.lib iphlpapi.lib
if errorlevel 1 exit /b 1
echo BUILD_OK
