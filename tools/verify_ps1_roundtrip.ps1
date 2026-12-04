$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$psd = Join-Path $root "build\debug\psd.exe"
if (-not (Test-Path $psd)) {
    $psd = Join-Path $root "build\release\psd.exe"
}

$disc = $env:PSD_DISC
if (-not $disc) {
    $found = Get-ChildItem -Path $root -Filter *.cue -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -notmatch '\\build\\' } |
        Select-Object -First 1
    if ($found) {
        $disc = $found.FullName
    }
}

if (-not $disc) {
    Write-Output "No PlayStation disc image found. Synthetic round-trip tests are the verification for this workspace."
    exit 2
}
if (-not (Test-Path $psd)) {
    Write-Error "psd was not built. Configure and build the debug or release preset first."
}

$work = Join-Path $env:TEMP ("psd_real_verify_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $extract = Join-Path $work "extract"
    $prefix = Join-Path $work "rebuilt"

    & $psd disc inspect $disc --verify-ecc
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $psd rom extract $disc -o $extract --verify-ecc --emit-splat
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $built = & $psd disc build (Join-Path $extract "disc.json") -o $prefix
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $artifact = $null
    foreach ($line in $built) {
        if ($line -like "Wrote *") {
            $artifact = $line.Substring(6).Trim()
        }
    }
    if (-not $artifact) {
        if ($disc.ToLower().EndsWith(".iso")) {
            $artifact = $prefix + ".iso"
        } else {
            $artifact = $prefix + ".cue"
        }
    }
    if (-not (Test-Path $artifact)) {
        Write-Error "build did not produce $artifact"
    }
    & $psd disc verify $disc $artifact
    exit $LASTEXITCODE
} finally {
    if (Test-Path $work) {
        Remove-Item -Recurse -Force $work
    }
}
