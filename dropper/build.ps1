<#
.SYNOPSIS
  Build the Umbra first-stage stub and the sample dropper.

.DESCRIPTION
  Requires MSVC (cl, lib) and Python 3 on PATH.  The script locates
  vcvars64.bat / vcvars32.bat through vswhere or the default Visual Studio
  install directories, imports the compiler environment, then:

    * compiles the stub sources and links the position-independent blob with
      build_stub.py  ->  build\stub\<arch>\stub.bin + stub_meta.txt
    * optionally embeds a payload EXE into the dropper and compiles it
      ->  build\dropper\dropper.exe

.PARAMETER Arch
  x64, x86 or both.  Default: x64.

.PARAMETER Payload
  Optional payload executable for the dropper.  payload.h is generated from
  it by dropper\make_payload.py into build\dropper.

.PARAMETER Clean
  Delete the build directory first.

.EXAMPLE
  .\build.ps1 -Arch both

.EXAMPLE
  .\build.ps1 -Payload .\hello.exe
#>
[CmdletBinding()]
param(
    [ValidateSet('x64', 'x86', 'both')]
    [string]$Arch = 'x64',
    [string]$Payload,
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$stubDir = Join-Path $root 'stub'
$dropDir = Join-Path $root 'dropper'
$buildDir = Join-Path $root 'build'

function Get-VcVars {
    param([string]$Architecture)
    $name = if ($Architecture -eq 'x64') { 'vcvars64.bat' } else { 'vcvars32.bat' }
    $found = @()
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $installs = & $vswhere -latest -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath 2>$null
        foreach ($install in $installs) {
            $found += Join-Path $install "VC\Auxiliary\Build\$name"
        }
    }
    foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $base) { continue }
        $vsRoot = Join-Path $base 'Microsoft Visual Studio'
        if (Test-Path $vsRoot) {
            $found += Get-ChildItem $vsRoot -Recurse -Filter $name -ErrorAction SilentlyContinue |
                ForEach-Object { $_.FullName }
        }
    }
    $path = $found | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $path) { throw "MSVC $Architecture environment ($name) not found" }
    return $path
}

function Import-VcEnvironment {
    param([string]$Architecture)
    $vcvars = Get-VcVars $Architecture
    Write-Host "==> $vcvars"
    $lines = & cmd /c "`"$vcvars`" >nul && set"
    foreach ($line in $lines) {
        if ($line -match '^([^=]+)=(.*)$') {
            Set-Item -Path "env:$($matches[1])" -Value $matches[2]
        }
    }
}

function Invoke-StubBuild {
    param([string]$Architecture)

    Import-VcEnvironment $Architecture
    $out = Join-Path $buildDir "stub\$Architecture"
    New-Item -ItemType Directory -Force $out | Out-Null

    $sources = @(
        'stub.cpp', 'region_check.cpp', 'anti_debug.cpp', 'anti_vm.cpp',
        'anti_hook.cpp', 'integrity.cpp', 'pcs.cpp', 'decision_engine.cpp'
    )
    if ($Architecture -eq 'x86') { $sources += 'x86crt.cpp' }

    Write-Host "==> cl ($Architecture): $($sources -join ' ')"
    Push-Location $stubDir
    try {
        & cl /c /O1 /GS- /guard:cf- /EHsc- /nologo "/Fo$out\" @sources
        if ($LASTEXITCODE -ne 0) { throw "cl failed ($LASTEXITCODE)" }

        # Object order matters only for layout; stub_entry is forced last.
        $objects = @('pcs', 'decision_engine', 'integrity', 'anti_vm',
                     'anti_hook', 'anti_debug', 'region_check')
        if ($Architecture -eq 'x64') {
            # __chkstk lives inside libcmt.lib as a long-named member; the
            # member name is resolved by "lib /list" and extracted by name.
            $member = & lib /nologo /list libcmt.lib |
                Where-Object { $_.Trim() -match '\\chkstk\.obj$' } |
                Select-Object -First 1
            if (-not $member) { throw 'chkstk.obj not found in libcmt.lib' }
            $member = $member.Trim()
            Push-Location $out
            try {
                Remove-Item chkstk.obj -ErrorAction SilentlyContinue
                & lib /nologo "/extract:$member" libcmt.lib
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path chkstk.obj)) {
                    throw 'chkstk.obj extraction failed'
                }
            } finally { Pop-Location }
            $objects += 'chkstk'
        } else {
            $objects += 'x86crt'
        }
        $objects += 'stub'
        $objectPaths = $objects | ForEach-Object { Join-Path $out "$_.obj" }

        $blob = Join-Path $out 'stub.bin'
        $meta = Join-Path $out 'stub_meta.txt'
        Write-Host "==> build_stub.py -> $blob"
        & python build_stub.py $blob $meta @objectPaths
        if ($LASTEXITCODE -ne 0) { throw "build_stub.py failed ($LASTEXITCODE)" }
        Write-Host "    stub_entry = $(Get-Content $meta)"
    } finally { Pop-Location }
}

function Invoke-DropperBuild {
    Import-VcEnvironment 'x64'
    $out = Join-Path $buildDir 'dropper'
    New-Item -ItemType Directory -Force $out | Out-Null
    Push-Location $dropDir
    try {
        if ($Payload) {
            $payloadPath = (Resolve-Path $Payload).Path
            Write-Host "==> make_payload.py $payloadPath"
            & python make_payload.py $payloadPath (Join-Path $out 'payload.h')
            if ($LASTEXITCODE -ne 0) { throw "make_payload.py failed ($LASTEXITCODE)" }
        }
        if (-not (Test-Path (Join-Path $out 'payload.h'))) {
            Write-Warning "payload.h missing: pass -Payload <exe> to build the dropper (skipped)"
            return
        }
        Write-Host '==> cl dropper.cpp'
        & cl /nologo /O1 /EHsc "/I$out" "/Fo$out\" "/Fe:$out\dropper.exe" dropper.cpp
        if ($LASTEXITCODE -ne 0) { throw "dropper cl failed ($LASTEXITCODE)" }
        Write-Host "    $out\dropper.exe"
    } finally { Pop-Location }
}

if ($Clean -and (Test-Path $buildDir)) {
    Remove-Item $buildDir -Recurse -Force
}

$architectures = if ($Arch -eq 'both') { @('x64', 'x86') } else { @($Arch) }
foreach ($architecture in $architectures) {
    Invoke-StubBuild $architecture
}
Invoke-DropperBuild

Write-Host 'done.'
