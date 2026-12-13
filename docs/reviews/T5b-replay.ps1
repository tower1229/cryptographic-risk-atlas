#requires -Version 7.4
param([string] $OutputDirectory = 'dist/t5b-local')

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = (Resolve-Path -LiteralPath "$PSScriptRoot/../..").Path
Push-Location -LiteralPath $root
try {
    if (Test-Path -LiteralPath $OutputDirectory) {
        throw "Choose a new output directory. Already exists: $OutputDirectory"
    }
    New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
    $out = (Resolve-Path -LiteralPath $OutputDirectory).Path
    $t1 = Join-Path $out 't1.json'
    $candidate = Join-Path $out 'candidate.json'
    $a8 = Join-Path $out 'a8.json'
    $receipt = Join-Path $out 'receipt.json'
    New-Item -ItemType Directory -Path "$out/a8" | Out-Null

    node scripts/release/rebuild-snapshot.mjs $t1
    node scripts/export-public.mjs > $candidate
    git archive --format=tar "--output=$out/a8-input.tar" 527e93a data schemas scripts methodology
    tar -xf "$out/a8-input.tar" -C "$out/a8"
    Push-Location -LiteralPath "$out/a8"
    try { node scripts/export-public.mjs > $a8 } finally { Pop-Location }
    if ((Get-FileHash -LiteralPath $a8).Hash -ne 'c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e') {
        throw 'Original A8 hash mismatch'
    }

    npm run --silent check:phase1 -- --expect t3c > "$out/phase1-source.json"
    npm run --silent check:phase1 -- --expect t3c --snapshot $candidate > "$out/phase1-snapshot.json"
    node docs/reviews/T5b-check.mjs $t1 $candidate > "$out/audit.json"
    node docs/reviews/T5b-offline.mjs $candidate "$out/intake" > "$out/offline.json"
    node scripts/review-release.mjs $t1 $candidate > "$out/comparison.json"
    node scripts/release/rebuild-initial-receipt.mjs $t1 $candidate $receipt > "$out/release-summary.json"
    node scripts/review-release.mjs $t1 $candidate $receipt

    $savedBefore = $env:PQC_OBSERVATION_BEFORE
    $savedAfter = $env:PQC_OBSERVATION_AFTER
    $env:PQC_OBSERVATION_BEFORE = $a8
    $env:PQC_OBSERVATION_AFTER = $candidate
    try {
        npm run check | Tee-Object -FilePath "$out/check.log"
    } finally {
        $env:PQC_OBSERVATION_BEFORE = $savedBefore
        $env:PQC_OBSERVATION_AFTER = $savedAfter
    }
    npm run check:release -- "$out/rehearsal" | Tee-Object -FilePath "$out/check-release.log"
    node -e '
        const assert = require("node:assert/strict");
        const {readFileSync} = require("node:fs");
        const {join} = require("node:path");
        const {createHash} = require("node:crypto");
        const out = process.argv[1];
        const read = (file) => readFileSync(join(out, file));
        assert.deepEqual(read("phase1-source.json"), read("phase1-snapshot.json"));
        assert.deepEqual(read("candidate.json"), read("rehearsal/public.json"));
        assert.deepEqual(read("release-summary.json"), readFileSync("releases/0.6.0/initial-impact-index.json"));
        const lines = read("rehearsal/SHA256SUMS").toString("utf8").trim().split(/\r?\n/);
        assert.equal(lines.length, 25);
        for (const line of lines) {
            const [hash, name] = line.split("  ");
            assert.equal(createHash("sha256").update(read(join("rehearsal", name))).digest("hex"), hash, name);
        }
        console.log("Both public exports and both source/snapshot reports match byte-for-byte. Release summary and 25 rehearsal checksums verified.");
    ' $out
    git diff --check
    git diff --cached --check
    git status --short --branch
    Write-Output "T5b outputs: $out"
} finally {
    Pop-Location
}
