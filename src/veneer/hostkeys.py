"""Per-deployment SSH host key generation (no two operators share host keys)."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

# Key types in the order OpenSSH's `ssh-keygen -A` creates them.
HOST_KEY_TYPES = ("rsa", "ecdsa", "ed25519")


def _generate(kind: str):  # type: ignore[no-untyped-def]
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)
    if kind == "ecdsa":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(f"Unknown host key type: {kind}")


def host_key_paths(runtime_dir: Path, kind: str) -> tuple[Path, Path]:
    priv = Path(runtime_dir) / f"ssh_host_{kind}_key"
    return priv, priv.with_name(priv.name + ".pub")


def ensure_host_keys(runtime_dir: Path, comment: str = "") -> dict[str, tuple[Path, Path]]:
    """Create ssh_host_{rsa,ecdsa,ed25519}_key(.pub) in runtime_dir if missing.

    Existing key pairs are preserved so rebuilding a persona never rotates the
    host fingerprint returning attackers already have in known_hosts.
    """
    out: dict[str, tuple[Path, Path]] = {}
    for kind in HOST_KEY_TYPES:
        priv_path, pub_path = host_key_paths(runtime_dir, kind)
        if not (priv_path.is_file() and pub_path.is_file()):
            key = _generate(kind)
            priv_bytes = key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.OpenSSH,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_bytes = key.public_key().public_bytes(
                encoding=serialization.Encoding.OpenSSH,
                format=serialization.PublicFormat.OpenSSH,
            )
            if comment:
                pub_bytes += b" " + comment.encode()
            priv_path.write_bytes(priv_bytes)
            pub_path.write_bytes(pub_bytes + b"\n")
            if os.name != "nt":
                os.chmod(priv_path, 0o600)
                os.chmod(pub_path, 0o644)
        out[kind] = (priv_path, pub_path)
    return out
