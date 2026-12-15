"""Offline identity and evidence trace for an authenticated public snapshot."""

import argparse
import hashlib
import json
from pathlib import Path


def trace(payload, digest, namespace, value):
    if hashlib.sha256(payload).hexdigest() != digest:
        raise ValueError("Unexpected public.json SHA-256")
    snapshot = json.loads(payload)
    if snapshot["schema_version"] != "0.6.0":
        raise ValueError("Unsupported snapshot schema")

    matches = []
    for entity in snapshot["entities"]:
        registrations = [i for i in entity["identifiers"]
                         if i["namespace"] == namespace and i["value"] == value]
        if registrations:
            matches.append((entity, registrations))

    report = {
        "release": snapshot["release"],
        "identity": "unrecognized" if not matches else "ambiguous" if len(matches) > 1 else "matched",
        "candidates": [entity["id"] for entity, _ in matches],
        "applicability": "not-evaluated",
    }
    if len(matches) != 1:
        return report

    entity, registrations = matches[0]
    facts = {f["id"]: f for e in snapshot["entities"] for f in e["facts"]}
    evidence = {e["id"]: e for e in snapshot["evidence"]}
    decisions = {d["id"]: d for d in snapshot["decisions"]}
    bindings = {b["id"]: b for b in snapshot["bindings"]}
    relevant = {fid for item in registrations for fid in item["facts"]}
    branches = []
    for row in snapshot["decisions"] + snapshot["projections"]:
        if row["scope"]["entity"] != entity["id"]:
            continue
        branch = {"record": row}
        relevant.update(row["basis"])
        if "path" in row:
            branch["original"] = decisions[row["decision"]]
            branch["binding"] = bindings[row["path"]]
            relevant.update(row["binding_basis"])
        branches.append(branch)
    sources = {sid for fid in relevant for sid in facts[fid]["evidence"]}
    report.update(registrations=registrations, branches=branches,
                  facts=[facts[fid] for fid in sorted(relevant)],
                  evidence=[evidence[sid] for sid in sorted(sources)])
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("digest", help="trusted SHA-256 of the exact file")
    parser.add_argument("namespace")
    parser.add_argument("value")
    args = parser.parse_args()
    print(json.dumps(trace(args.snapshot.read_bytes(), args.digest, args.namespace, args.value), indent=2))
