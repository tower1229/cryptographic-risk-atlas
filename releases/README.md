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
