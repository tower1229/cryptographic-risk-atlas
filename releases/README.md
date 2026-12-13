# Actual version approval

`npm run check:release:actual` builds the current public export and verifies the approved history. CI runs the same command with `--snapshot` pointing to the public export it has just built and reproduced. The first approval rebuilds T1, reconciles the preserved T3a/T3b/T3c dispositions against the T5b endpoint, and checks the exact impact index and full receipt against their recorded digests. [Initial approval](0.6.0/approval.json) · [Signed impact index](0.6.0/initial-impact-index.json)

For the next data change:

1. Use a full local history and start with the last approved source commit. The first such commit is `c3d68a3073c3301e084957b1a940216896e9c1dd9760b9042cc0402a98388176`. Rebuild its public snapshot, then export the proposed version from the changes under review. Keep the exact bytes and compare the two. With the current schema and methodology, the following commands build both files from the repository root. PowerShell users need version 7.4+ for native byte redirection.

   ```sh
   node --input-type=module -e "import { rebuildSnapshot, serializeSnapshot } from './scripts/release/rebuild-snapshot.mjs'; process.stdout.write(serializeSnapshot(rebuildSnapshot(process.argv[1])));" c3d68a3073c3301e084957b1a940216896e9c1dd9760b9042cc0402a98388176 > old-public.json
   node scripts/export-public.mjs > proposed-public.json
   node scripts/review-release.mjs old-public.json proposed-public.json > change-queue.json
   ```

2. Review each changed published object and criterion item, including affected paths. Specify every old direct and projected case's retained, replaced or withdrawn ranges. Use `buildReceipt(before, after, { trigger, replacements, explainChange, reviewFact })` from the native verifier to enumerate the receipt and partition same-ID or explicitly mapped replacements. Supply the reviewed reasons and dispositions in the two callbacks. Check its partitions and adjust the scope and reasons where the review requires a finer split. Keep unresolved individual reviews as `individual-review`. Verify the resulting complete JSON by passing it as the third argument to `scripts/review-release.mjs`. [Native comparison and verifier](../scripts/review-release.mjs)

3. Commit that receipt under `releases/` alongside the ledger and append one approved entry to [approvals.json](approvals.json). Set `before_commit` to the full approved source Git ID, `after_sha256` to the new public export's SHA-256, `receipt` to its JSON basename, and `receipt_sha256` to the receipt file's SHA-256. The approved entry and the receipt belong in the same reviewed data change. Both hashes are of the original bytes and use lowercase hexadecimal. Keep LF when saving the committed receipt.

4. Run `npm run check:release:actual` on the proposed source. Its endpoint must match the new approval. For the next change, use a retained Git commit that exports those same approved bytes as the new `before_commit`. The check rebuilds intermediate endpoints from those Git references. Schema or methodology migrations need their own compatible history reconstruction before switching the approval.

Repository review establishes who approved the data and reason text. The automated check reconciles exact bytes, version headers, change coverage, criterion items and old scope partitions. Changes to the approval ledger and verifier are themselves subject to repository review. CLI or documentation changes that produce identical export bytes use the existing approval.

The frozen 0.6.0 approval includes the original DSA and SSH, HMAC-MD5, and ML-DSA-44 dispositions in `0.6.0/`. The separate [0.5.0 migration ledger](migration-0.5.0.json) accounts for the reviewed source at `c16ee07`. The migration audit runs as part of `npm run check:release`.

## Migration and rehearsal checks

From the repository root with Node.js 24, locked dependencies and a full Git history, run `npm run check:release -- <output-directory>`. The default is `dist/acceptance-0.6.0/`. The command writes full and public exports, the migration accounting, complete rehearsal snapshots and receipts, an index and `SHA256SUMS`. It reopens the generated snapshots and recomputes their digests. The rehearsals cover scope changes, numeric threshold changes in both directions, binding changes, the winning criterion and evidence changes. The thresholds and RSA-2048 evidence correction in those exercises are hypothetical. The approved export remains subject to the actual-version check above.

The observation matrix uses the verified prior public export reconstructed by `node scripts/release/rebuild-observation-baseline.mjs <new-json-path>` and a new current public export. Set `PQC_OBSERVATION_BEFORE` and `PQC_OBSERVATION_AFTER` to those JSON paths before running `npm run check`. [Query regression scope](../tests/query-contract/README.md)

## Quantitative criterion diagnostics

Run `npm run --silent diagnose:criteria` on the current source or add `-- --snapshot public.json` to inspect a saved export. Findings appear in JSON and keep exit status zero. Invalid input exits nonzero.

The screen compares `R16-A` bounds with both quantum verdicts and `M-QV-002` bounds with `quantum-safe`. For a conflict, reopen the cited fact and source, compare the bound and unit, and review overlap in use, property, threat and conditions. Follow the originating decision and path for a projection. `review-needed` flags hits requiring basis or qualitative review. `information-insufficient` indicates an incomplete range or incomparable values, and `no-overlapping-bound` records the lack of a shared scope. Review qualitative implications and intermediate component facts separately. [Criteria and precedence](../METHODOLOGY.md#3-final-statuses)

## Candidate build

On a clean commit, run `npm run build:candidate -- <new-output-directory>`. The default is `dist/release-candidate`. Verify both bundles with `node scripts/candidate/verify-maintainer.mjs <output-directory> <git-commit>`. The packaged READMEs describe the native receipt check, the consumer checksum check and offline examples.
