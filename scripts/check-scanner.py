"""Generate a fresh CBOM from synthetic source and exercise the delivered CLI."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

# PQBlocks/cbom-scanner 38c9ff7868fd19657bd3ae27eaf3c9850e5b87a4
DIGESTS = {
    "__init__.py": "37d263dd50754b647e54f27adf6999e5d97d8221ec41fcde8b8ab9346cf2d454",
    "cbom.py": "347f57a393f66cbba65d22da386d0d015e63b0655bba0fb4801690d2d362a19a",
    "discovery.py": "370046f95aec32a933ebef841faad0aac918ca4b5c0d712ae6ecd2377409db32",
    "models.py": "207c86ddfca33dd5251db4c4385b0a0bab493f51b03066ddd21ade864cc482bd",
}

# Parsed as text by the scanner. No cryptographic libraries are loaded.
SOURCE = """
import hashlib
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_65
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.asymmetric import ec

def example(message, key):
    hashlib.sha256(message)
    hashlib.sha1(message)
    hashlib.md5(message)
    RSA.generate(2048)
    AES.new(key, AES.MODE_GCM)
    ec.generate_private_key(ec.SECP256K1())
"""

EXPECTED = {
    "ML-KEM-768": ("matched", "entity", "ml-kem-768"),
    "ML-DSA-65": ("matched", "entity", "ml-dsa-65"),
    "SHA-256": ("partial", None, None),
    "SHA-1": ("partial", None, None),
    "MD5": ("unrecognized", None, None),
    "RSA-2048": ("unrecognized", None, None),
    "AES-256": ("matched", "primitive", "aes-256"),
    "ECDSA-P256": ("unrecognized", None, None),
}


def generate(src):
    # Only import the four reviewed files. Ignore any local startup hooks,
    # other modules and bytecode caches in the supplied checkout.
    if not sys.flags.isolated or not sys.flags.no_site:
        raise SystemExit("Run with python3 -I -S")
    with TemporaryDirectory(prefix="pqc-scanner-") as folder:
        package = Path(folder) / "pqblocks_scan"
        package.mkdir()
        for name, digest in DIGESTS.items():
            data = (src / "pqblocks_scan" / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("Unexpected scanner source bytes in " + name)
            (package / name).write_bytes(data)
        sys.path.insert(0, folder)
        try:
            from pqblocks_scan.discovery import ASTDiscovery
            from pqblocks_scan.cbom import CBOMGenerator
            return CBOMGenerator.generate(ASTDiscovery().scan(SOURCE, "synthetic.py"))
        finally:
            sys.path.pop(0)


def check(src, root, snapshot):
    bom = generate(src)
    command = ["node", "examples/cyclonedx/run.mjs", str(snapshot.resolve()), "-"]
    reply = subprocess.run(command, cwd=root, input=json.dumps(bom).encode(),
                           stdout=subprocess.PIPE, check=True)
    report = json.loads(reply.stdout)
    rows = report["rows"]
    if len(rows) != len(EXPECTED) or {row["name"] for row in rows} != EXPECTED.keys():
        raise ValueError("Scanner output or adapter row count changed")
    for row in rows:
        name = row["name"]
        if (row["status"], row.get("scope"), row.get("entityId")) != EXPECTED[name]:
            raise ValueError("Unexpected identity for " + name)
        if row["status"] != "matched":
            if "risk" in row:
                raise ValueError("Risk report for unresolved " + name)
            continue
        risk = row["risk"]
        if risk["status"] != "conditional" or risk["constraints"] or not risk["branches"]:
            raise ValueError("Unexpected risk application for " + name)
        for branch in risk["branches"]:
            if ("status" in branch or branch["applicability"] != "conditional"
                    or not branch["requirements"] or not branch["citations"]):
                raise ValueError("Unsupported inference for " + name)
    print(json.dumps({"release": report["release"], "rows": len(rows),
                      "identities": EXPECTED}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", type=Path, help="Pinned scanner src directory")
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="Verified distribution directory or repository root")
    args = parser.parse_args()
    check(args.src, args.root, args.snapshot)
