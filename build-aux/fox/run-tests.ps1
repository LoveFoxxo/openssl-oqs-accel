# Build and run the fxo test suite on Windows with MSVC.
#
#   pwsh -File build-aux/fox/run-tests.ps1            # configure, build, test
#   pwsh -File build-aux/fox/run-tests.ps1 -Clean     # wipe the build tree first
#
# The package is self-contained: googletest is vendored under
# external/googletest, so this script needs only CMake and Visual Studio.

param(
    [string]$Config = "Release",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$build = Join-Path $root "build\fox-tests"

$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$vs = $null
if (Test-Path $vswhere) {
    $vs = & $vswhere -latest -products * -property installationPath
}
if (-not $vs -and (Test-Path "T:\sys\VisualStudio\Community")) {
    $vs = "T:\sys\VisualStudio\Community"
}
if (-not $vs) {
    throw "Visual Studio not found; install the C++ build tools or set the path in this script."
}

$vcvars = Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) {
    throw "vcvars64.bat not found under $vs"
}

if ($Clean -and (Test-Path $build)) {
    Remove-Item -Recurse -Force $build
}

$bat = Join-Path $env:TEMP "fox-tests-run.bat"
@"
@echo off
call "$vcvars" >nul
if errorlevel 1 exit /b 1
cmake -S "$root\test\fox" -B "$build" -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=$Config
if errorlevel 1 exit /b 1
cmake --build "$build"
if errorlevel 1 exit /b 1
ctest --test-dir "$build" --output-on-failure
"@ | Set-Content -Encoding ascii $bat

& cmd.exe /c $bat
exit $LASTEXITCODE
