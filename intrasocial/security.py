"""Security primitives: password hashing, bearer tokens, and X25519 + AES-256-GCM E2EE."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_KEY_LEN = 32
DM_KDF_INFO = b"intrasocial-e2ee-dm-v1"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _b64d(encoded: str) -> bytes:
    padded = encoded + "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def sanitize_text(value: str) -> str:
    """Escape HTML characters before embedding user content inside styled HTML containers."""
    return html.escape(value or "", quote=True)


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a random 16-byte salt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_KEY_LEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64e(salt)}${_b64e(derived)}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt digest using constant-time comparison."""
    try:
        scheme, n_str, r_str, p_str, salt_b64, digest_b64 = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=_b64d(salt_b64),
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=SCRYPT_KEY_LEN,
        )
        return hmac.compare_digest(derived, _b64d(digest_b64))
    except Exception:
        return False


def create_access_token(
    user_id: int,
    username: str,
    role: str,
    secret: str,
    ttl_seconds: int = 86400,
) -> str:
    """Create a signed HMAC-SHA256 bearer token."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    header_seg = _b64e(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_seg = _b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_seg}.{payload_seg}.{_b64e(sig)}"


def verify_access_token(token: str, secret: str) -> dict[str, Any]:
    """Verify token signature and expiration; return decoded payload or raise ValueError."""
    if not token or token.count(".") != 2:
        raise ValueError("Malformed authentication token.")
    header_seg, payload_seg, sig_seg = token.split(".")
    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        provided_sig = _b64d(sig_seg)
    except Exception as exc:
        raise ValueError("Invalid token signature encoding.") from exc

    if not hmac.compare_digest(expected_sig, provided_sig):
        raise ValueError("Invalid authentication token signature.")

    try:
        payload = json.loads(_b64d(payload_seg).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Corrupted token payload.") from exc

    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Authentication token has expired.")
    return payload


def generate_x25519_keypair() -> tuple[bytes, str]:
    """Generate an X25519 key pair; return (raw_private_bytes, public_key_b64)."""
    private_key = X25519PrivateKey.generate()
    raw_priv = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw_priv, _b64e(raw_pub)


def encrypt_private_key(private_bytes: bytes, passphrase: str) -> tuple[str, str, str]:
    """Encrypt an X25519 private key under a user passphrase via scrypt + AES-256-GCM."""
    if not passphrase:
        raise ValueError("Passphrase is required to protect private key.")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    wrapping_key = hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )
    ciphertext = AESGCM(wrapping_key).encrypt(nonce, private_bytes, b"intrasocial-privkey-v1")
    return _b64e(ciphertext), _b64e(salt), _b64e(nonce)


def decrypt_private_key(
    encrypted_b64: str,
    salt_b64: str,
    nonce_b64: str,
    passphrase: str,
) -> bytes:
    """Decrypt a stored X25519 private key using the user's passphrase."""
    wrapping_key = hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=_b64d(salt_b64),
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )
    try:
        return AESGCM(wrapping_key).decrypt(
            _b64d(nonce_b64),
            _b64d(encrypted_b64),
            b"intrasocial-privkey-v1",
        )
    except Exception as exc:
        raise ValueError("Unable to unlock private key with provided passphrase.") from exc


def key_fingerprint(public_key_b64: str) -> str:
    """Compute a readable SHA-256 fingerprint for out-of-band key verification."""
    if not public_key_b64:
        return "UNAVAILABLE"
    digest = hashlib.sha256(_b64d(public_key_b64)).hexdigest().upper()
    return "-".join(digest[i : i + 4] for i in range(0, 24, 4))


def _derive_dm_key(my_private_bytes: bytes, peer_public_key_b64: str, salt: bytes) -> bytes:
    priv = X25519PrivateKey.from_private_bytes(my_private_bytes)
    peer_pub = X25519PublicKey.from_public_bytes(_b64d(peer_public_key_b64))
    shared_secret = priv.exchange(peer_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=DM_KDF_INFO,
    ).derive(shared_secret)


def encrypt_direct_message(
    sender_private_bytes: bytes,
    recipient_public_key_b64: str,
    plaintext: str,
    sender_id: int,
    recipient_id: int,
    timestamp_iso: str,
) -> dict[str, str]:
    """Encrypt a direct message end-to-end using X25519 ECDH + HKDF-SHA256 + AES-256-GCM."""
    if not plaintext or not plaintext.strip():
        raise ValueError("Message content cannot be empty.")
    salt = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    aes_key = _derive_dm_key(sender_private_bytes, recipient_public_key_b64, salt)
    aad = f"{sender_id}|{recipient_id}|{timestamp_iso}".encode("utf-8")
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), aad)

    sender_pub = X25519PrivateKey.from_private_bytes(sender_private_bytes).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "ciphertext_b64": _b64e(ciphertext),
        "nonce_b64": _b64e(nonce),
        "salt_b64": _b64e(salt),
        "sender_public_key_b64": _b64e(sender_pub),
    }


def decrypt_direct_message(
    my_private_bytes: bytes,
    peer_public_key_b64: str,
    ciphertext_b64: str,
    nonce_b64: str,
    salt_b64: str,
    sender_id: int,
    recipient_id: int,
    timestamp_iso: str,
) -> str:
    """Decrypt an end-to-end encrypted direct message and verify its AAD metadata."""
    aes_key = _derive_dm_key(my_private_bytes, peer_public_key_b64, _b64d(salt_b64))
    aad = f"{sender_id}|{recipient_id}|{timestamp_iso}".encode("utf-8")
    try:
        plaintext_bytes = AESGCM(aes_key).decrypt(
            _b64d(nonce_b64),
            _b64d(ciphertext_b64),
            aad,
        )
        return plaintext_bytes.decode("utf-8")
    except Exception as exc:
        raise ValueError("Decryption failed: invalid key or message integrity check.") from exc
