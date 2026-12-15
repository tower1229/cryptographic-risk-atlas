# Data snapshots and verification

[Cryptographic Risk Atlas](https://tower1229.github.io/cryptographic-risk-atlas/) · PQC Risk DB

[GitHub Releases](https://github.com/tower1229/cryptographic-risk-atlas/releases) lists published versions. If no release is listed, use the source build below. A CI artifact is a preview until the release owner publishes it.

For a published release, download the versioned archive and verify its SHA-256 against an independently trusted digest before extraction. In the extracted `bundle/`, use Node.js 24 to run `node --permission --allow-fs-read=. verify.mjs` with the trusted source commit as the final argument. Check a standalone public.json against `public.sha256` in an authenticated version.json. You can read the JSON without Node.js.

## Citing a snapshot

Cite **PQC Risk DB**, the database published by **Cryptographic Risk Atlas**. Record the source commit, distribution version if available, public.json SHA-256, schema version, methodology, data and criteria revisions. Include the entity and decision IDs, applicable conditions and the original source locators. The [live site](https://tower1229.github.io/cryptographic-risk-atlas/) follows the main branch and can change between releases.

## Prepare a distribution

Choose a unique calendar version `YYYY.M.sequence` for each package. Schema version identifies data format, methodology revision identifies decision rules, and data revision identifies the public records. The snapshot file digest covers the exact exported bytes. Review changes.json for all transitions after your installed snapshot. A package-only update can preserve the snapshot digest.

From a clean checkout with full history, Node.js 24 and locked dependencies, use a new directory. The following version is illustrative.

```sh
npm run check:all
npm run build:distribution -- 2026.12.1 dist/bundle
cd dist/bundle
node --permission --allow-fs-read=. verify.mjs
node scripts/batch.mjs public.json examples/batch/requests.jsonl
```

The [manual workflow](../.github/workflows/distribution.yml) runs the checks, packages the consumer files, verifies a fresh extraction and uploads a review artifact. The workflow has read-only repository permissions. Before publishing, check the chosen commit's cross-platform CI, included material, [license scope](../LICENSE_POLICY.md), [third-party notices](../THIRD_PARTY.md), source terms, version uniqueness and channel. Publish the archive, digest, public.json, version.json, changes.json and CHANGELOG.md together at the verified commit. Record the commit and archive digest through a trusted channel. Keep earlier versions immutable.

## Actual version approval

`npm run check:release:actual` builds the current public export and verifies the approved history. CI runs the same command with `--snapshot` pointing to the public export it has just built and reproduced. The first approval rebuilds T1, reconciles the preserved T3a/T3b/T3c dispositions against the T5b endpoint, and checks the exact impact index and full receipt against their recorded digests. [Initial approval](0.6.0/approval.json) · [Signed impact index](0.6.0/initial-impact-index.json)

For the next data change:

1. Use a full local history. Before editing data, run `npm run check:release:actual` on the approved base and record its full `git rev-parse HEAD`. The last `after_sha256` in [approvals.json](approvals.json) identifies the required baseline bytes. The same entry's `before_commit` identifies the preceding version. Use the recorded base in place of `BASE_COMMIT` below. Run these commands from the repository root with new output paths.

   ```sh
   node scripts/release/rebuild-snapshot.mjs --commit BASE_COMMIT old-public.json
   node scripts/check-real-release.mjs --snapshot old-public.json
   npm run export:public -- --output proposed-public.json
   node scripts/review-release.mjs old-public.json proposed-public.json --output change-queue.json
   ```

   Check the baseline before appending a new approval entry. Reconstruction reads the chosen commit's reviewed records, criteria and methodology version using the current publisher. For example, the [composite review](../docs/reviews/composite-components.zh-CN.md) compares the 0.3.0 baseline at `b67da8d` with 0.3.1. The criteria digest stays identical across that transition.

2. Review each changed published object and criterion item, including affected paths. Specify every old direct and projected case's retained, replaced or withdrawn ranges. Use `buildReceipt(before, after, { trigger, replacements, explainChange, reviewFact })` from the native verifier to enumerate the receipt and partition same-ID or explicitly mapped replacements. Supply the reviewed reasons and dispositions in the two callbacks. Check its partitions and adjust the scope and reasons where the review requires a finer split. Keep unresolved individual reviews as `individual-review`. Verify the resulting complete JSON by passing it as the third argument to `scripts/review-release.mjs`. [Native comparison and verifier](../scripts/review-release.mjs)

3. Commit that receipt under `releases/` alongside the ledger and append one approved entry to [approvals.json](approvals.json). Set `before_commit` to the full approved source Git ID, `after_sha256` to the new public export's SHA-256, `receipt` to its JSON basename, and `receipt_sha256` to the receipt file's SHA-256. The approved entry and the receipt belong in the same reviewed data change. Both hashes are of the original bytes and use lowercase hexadecimal. Keep LF when saving the committed receipt.

4. Run `npm run check:release:actual` on the proposed source. Its endpoint must match the new approval. For the next change, use a retained Git commit that exports those same approved bytes as the new `before_commit`. The check rebuilds intermediate endpoints from those Git references. Schema or methodology migrations need their own compatible history reconstruction before switching the approval.

Repository review establishes who approved the data and reason text. The automated check reconciles exact bytes, version headers, change coverage, criterion items and old scope partitions. Changes to the approval ledger and verifier are themselves subject to repository review. CLI or documentation changes that produce identical export bytes use the existing approval.

The frozen 0.6.0 approval includes the original DSA and SSH, HMAC-MD5, and ML-DSA-44 dispositions in `0.6.0/`. The separate [0.5.0 migration ledger](migration-0.5.0.json) accounts for the reviewed source at `c16ee07`. The migration audit runs as part of `npm run check:release`.

## Migration and rehearsal checks

From the repository root with Node.js 24, locked dependencies and a full Git history, run `npm run check:release -- <output-directory>`. The default is `dist/acceptance-0.6.0/`. The command writes full and public exports, the migration accounting, complete rehearsal snapshots and receipts, an index and `SHA256SUMS`. It reopens the generated snapshots and recomputes their digests. The rehearsals cover scope changes, numeric threshold changes in both directions, binding changes, the winning criterion and evidence changes. The thresholds and RSA-2048 evidence correction in those exercises are hypothetical. The approved export remains subject to the actual-version check above.

`npm run check` rebuilds the prior observation snapshot when needed. Use `node scripts/release/rebuild-observation-baseline.mjs a8.json` to save a copy. `npm run check:all` runs the complete checks from a clean checkout, compares stdout and file exports, verifies the actual approval and migration rehearsals, builds and verifies two candidate packages, and removes its temporary outputs. Use `npm run check:all -- --digest-file dist/platform-digests.json` to keep a SHA-256 manifest. CI compares data, generated statistics files, rehearsal snapshots and receipts, and reproducible candidate files from all three runners. Each runner verifies its candidate manifests and checksum lists with its local tool versions. The rehearsal index records local file paths. [Query regression scope](../tests/query-contract/README.md)

## Quantitative criterion diagnostics

Run `npm run --silent diagnose:criteria` on the current source or add `-- --snapshot public.json` to inspect a saved export. Findings appear in JSON and keep exit status zero. Invalid input exits nonzero.

The screen compares `R16-A` bounds with both quantum verdicts and `M-QV-002` bounds with `quantum-safe`. For a conflict, reopen the cited fact and source, compare the bound and unit, and review overlap in use, property, threat and conditions. Follow the originating decision and path for a projection. `review-needed` flags hits requiring basis or qualitative review. `information-insufficient` indicates an incomplete range or incomparable values, and `no-overlapping-bound` records the lack of a shared scope. Review qualitative implications and intermediate component facts separately. [Criteria and precedence](../METHODOLOGY.md#3-final-statuses)

## Candidate build

On a clean commit, run `npm run build:candidate`. The default output is `dist/release-candidate`. To build another copy, use `npm run build:candidate -- dist/release-candidate-repeat`. The builder requires a new directory. Verify both bundles with `npm run verify:candidate -- dist/release-candidate`, optionally appending the expected Git commit. The packaged READMEs describe the native receipt check, the consumer checksum check and offline examples.
