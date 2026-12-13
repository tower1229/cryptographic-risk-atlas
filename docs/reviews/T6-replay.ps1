#requires -Version 7.4
param(
    [string] $CandidateDirectory = 'dist/phase1-t6-candidate',
    [string] $OutputDirectory = 'dist/t6-replay'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path -LiteralPath "$PSScriptRoot/../..").Path
Push-Location -LiteralPath $root
try {
    $commit = git rev-parse HEAD
    if (git status --porcelain=v1 --untracked-files=all) {
        throw 'Replay from a clean checkout of the candidate implementation commit.'
    }
    $kit = (Resolve-Path -LiteralPath $CandidateDirectory).Path
    if (Test-Path -LiteralPath $OutputDirectory) {
        throw "Choose a new replay directory. Already exists: $OutputDirectory"
    }
    node scripts/t6/verify-maintainer.mjs $kit $commit
    node scripts/review-release.mjs "$kit/maintainer/t1-public.json" "$kit/consumer/public.json" "$kit/maintainer/release-receipt.json"

    New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
    $out = (Resolve-Path -LiteralPath $OutputDirectory).Path
    & "$PSScriptRoot/T5b-replay.ps1" -OutputDirectory "$out/t5b"
    npm run build:candidate -- "$out/repeat"
    node docs/reviews/T6-artifacts.mjs $kit $out $commit | Tee-Object -FilePath "$out/artifacts.json"
    git diff --check
    git diff --cached --check
    if ((git rev-parse HEAD) -ne $commit -or (git status --porcelain=v1 --untracked-files=all)) {
        throw 'The checked out candidate changed during replay.'
    }
    git status --short --branch
    Write-Output "T6 replay outputs: $out"
} finally {
    Pop-Location
}
