# Builds partition.c for user mode and runs its tests. Nothing is loaded into the kernel.
$ErrorActionPreference = 'Stop'
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -property installationPath
$out = Join-Path $PSScriptRoot 'x64'
New-Item -ItemType Directory -Force $out | Out-Null
cmd /c "call `"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && cl /nologo /W4 /WX /Zi /DHVMM_HOST_TEST /I `"$PSScriptRoot`" /Fo`"$out\\`" /Fd`"$out\\`" /Fe`"$out\partition_test.exe`" `"$PSScriptRoot\partition_test.c`" `"$PSScriptRoot\..\hvmm\partition.c`""
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& "$out\partition_test.exe"
exit $LASTEXITCODE
