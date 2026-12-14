# Author: Lechnio (https://github.com/Lechnio)
# Runs cargo with NVRTC available, so that the build includes the CUDA kernels.
#
# NVRTC (NVIDIA's CUDA compiler library, needed only to build) is installed
# once into .tools\ of this repository with pip --target and no pip cache:
# nothing goes into the Python installation or anywhere outside the project,
# and PATH is changed only for this process.
#
#   .\scripts\cargo.cmd                                      cargo build --release
#   .\scripts\cargo.cmd test --release -- --ignored gpu_     any other cargo command
# (call it through cargo.cmd: run from PowerShell, this script would lose "--")
#
# Plain `cargo build` works too; without NVRTC on the PATH it builds without
# CUDA and NVIDIA GPUs run on OpenCL.

# $args, not a param block: cargo's own options (--release, --) must pass untouched
$CargoArgs = @($args)
$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$Target = Join-Path $Root '.tools\nvrtc'
$Bin = Join-Path $Target 'nvidia\cuda_nvrtc\bin'
# 12.4 emits PTX that NVIDIA drivers from 550 (2024) on can load
$Package = 'nvidia-cuda-nvrtc-cu12==12.4.*'

if (-not (Test-Path (Join-Path $Bin 'nvrtc64_*.dll'))) {
    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command py -ErrorAction SilentlyContinue }
    if (-not $python) { throw 'Python (with pip) is needed once to fetch NVRTC; or build with plain cargo, without CUDA.' }
    Write-Host "Fetching NVRTC into $Target (once)"
    & $python.Source -m pip install --quiet --no-cache-dir --disable-pip-version-check --target $Target $Package
    if ($LASTEXITCODE -ne 0) { throw "pip could not install $Package" }
}

$env:PATH = "$Bin;$env:PATH"
# with NVRTC present, a build without the CUDA kernels is an error, not a fallback
$env:REQUIRE_CUDA = '1'

if (-not $CargoArgs) { $CargoArgs = @('build', '--release') }
Push-Location $Root
try {
    & cargo @CargoArgs
} finally {
    Pop-Location
}
exit $LASTEXITCODE
