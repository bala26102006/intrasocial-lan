"""Unit tests for OOP models, decorators, generators, and E2EE security."""

from __future__ import annotations

import pytest

from intrasocial.decorators import (
    AuthenticationError,
    AuthorizationError,
    RateLimitError,
    rate_limit,
    require_auth,
    require_role,
)
from intrasocial.generators import feed_page_generator, message_history_generator, stream_feed_items
from intrasocial.models import Comment, Message, Post, Role, User
from intrasocial.security import (
    create_access_token,
    decrypt_direct_message,
    decrypt_private_key,
    encrypt_direct_message,
    encrypt_private_key,
    generate_x25519_keypair,
    hash_password,
    key_fingerprint,
    sanitize_text,
    verify_access_token,
    verify_password,
)


def test_oop_models_validation_and_roles() -> None:
    admin = User(username="Alice_Admin", display_name="Alice Admin", role=Role.ADMIN)
    member = User(username="bob.user", display_name="Bob User", role=Role.MEMBER)
    assert admin.username == "alice_admin"
    assert admin.can_admin() is True
    assert admin.can_moderate() is True
    assert member.can_admin() is False
    assert member.can_moderate() is False

    with pytest.raises(ValueError):
        User(username="bad username!", display_name="Invalid")

    post = Post(author_id=1, title="Quarterly Update", content="All systems green.", category="Engineering")
    assert post.to_dict()["category"] == "Engineering"

    comment = Comment(post_id=1, author_id=2, content="Thanks for sharing.")
    assert comment.to_dict()["content"] == "Thanks for sharing."

    with pytest.raises(ValueError):
        Message(
            sender_id=1,
            recipient_id=1,
            ciphertext_b64="abc",
            nonce_b64="def",
            salt_b64="ghi",
            sender_public_key_b64="jkl",
        )


def test_password_hashing_and_jwt_tokens() -> None:
    digest = hash_password("StrongPass123!")
    assert verify_password("StrongPass123!", digest) is True
    assert verify_password("WrongPass123!", digest) is False

    token = create_access_token(user_id=7, username="alice", role="admin", secret="test-secret", ttl_seconds=60)
    payload = verify_access_token(token, "test-secret")
    assert payload["sub"] == "7"
    assert payload["username"] == "alice"

    with pytest.raises(ValueError):
        verify_access_token(token, "wrong-secret")


def test_e2ee_key_protection_and_dm_roundtrip() -> None:
    alice_priv, alice_pub = generate_x25519_keypair()
    bob_priv, bob_pub = generate_x25519_keypair()

    enc_priv, salt_b64, nonce_b64 = encrypt_private_key(alice_priv, "AlicePass123!")
    unlocked = decrypt_private_key(enc_priv, salt_b64, nonce_b64, "AlicePass123!")
    assert unlocked == alice_priv

    with pytest.raises(ValueError):
        decrypt_private_key(enc_priv, salt_b64, nonce_b64, "WrongPass")

    ts = "2026-12-07T10:00:00Z"
    plaintext = "Confidential LAN deployment credentials rotation completed."
    envelope = encrypt_direct_message(
        sender_private_bytes=alice_priv,
        recipient_public_key_b64=bob_pub,
        plaintext=plaintext,
        sender_id=1,
        recipient_id=2,
        timestamp_iso=ts,
    )
    assert plaintext not in envelope["ciphertext_b64"]

    # Bob decrypts using his private key and Alice's public key
    bob_decrypted = decrypt_direct_message(
        my_private_bytes=bob_priv,
        peer_public_key_b64=alice_pub,
        ciphertext_b64=envelope["ciphertext_b64"],
        nonce_b64=envelope["nonce_b64"],
        salt_b64=envelope["salt_b64"],
        sender_id=1,
        recipient_id=2,
        timestamp_iso=ts,
    )
    assert bob_decrypted == plaintext

    # Tampered AAD timestamp must fail GCM authentication
    with pytest.raises(ValueError):
        decrypt_direct_message(
            my_private_bytes=bob_priv,
            peer_public_key_b64=alice_pub,
            ciphertext_b64=envelope["ciphertext_b64"],
            nonce_b64=envelope["nonce_b64"],
            salt_b64=envelope["salt_b64"],
            sender_id=1,
            recipient_id=2,
            timestamp_iso="2026-12-07T10:00:01Z",
        )

    assert len(key_fingerprint(alice_pub).split("-")) == 6
    assert sanitize_text("<script>alert(1)</script>") == "&lt;script&gt;alert(1)&lt;/script&gt;"


def test_decorators_auth_rbac_and_rate_limit() -> None:
    @require_auth
    def protected(current_user: User | None = None) -> str:
        return current_user.username  # type: ignore[union-attr]

    @require_role(Role.ADMIN)
    def admin_only(current_user: User | None = None) -> str:
        return "ok"

    @rate_limit(max_calls=2, window_seconds=60)
    def limited(current_user: User | None = None) -> str:
        return "allowed"

    member = User(entity_id=2, username="member1", display_name="Member One", role=Role.MEMBER)
    admin = User(entity_id=1, username="admin1", display_name="Admin One", role=Role.ADMIN)

    with pytest.raises(AuthenticationError):
        protected(current_user=None)
    assert protected(current_user=member) == "member1"

    with pytest.raises(AuthorizationError):
        admin_only(current_user=member)
    assert admin_only(current_user=admin) == "ok"

    assert limited(current_user=member) == "allowed"
    assert limited(current_user=member) == "allowed"
    with pytest.raises(RateLimitError):
        limited(current_user=member)


def test_generators_lazy_feed_and_message_decryption() -> None:
    pages = {
        None: {"items": [{"id": 5}, {"id": 4}], "next_cursor": 4},
        4: {"items": [{"id": 3}, {"id": 2}], "next_cursor": 2},
        2: {"items": [{"id": 1}], "next_cursor": None},
    }
    calls: list[int | None] = []

    def fetch(cursor: int | None, _limit: int) -> dict:
        calls.append(cursor)
        return pages[cursor]

    gen = feed_page_generator(fetch, page_size=2)
    assert next(gen) == [{"id": 5}, {"id": 4}]
    # Second page has not been fetched until requested
    assert calls == [None]

    items = list(stream_feed_items(fetch, page_size=2, max_items=3))
    assert [i["id"] for i in items] == [5, 4, 3]

    alice_priv, alice_pub = generate_x25519_keypair()
    bob_priv, bob_pub = generate_x25519_keypair()
    ts = "2026-12-07T11:00:00Z"
    env = encrypt_direct_message(alice_priv, bob_pub, "Hello Bob", 1, 2, ts)
    env.update({"sender_id": 1, "recipient_id": 2, "created_at": ts})

    decrypted = list(
        message_history_generator(
            [env],
            lambda m: decrypt_direct_message(
                bob_priv,
                alice_pub,
                m["ciphertext_b64"],
                m["nonce_b64"],
                m["salt_b64"],
                m["sender_id"],
                m["recipient_id"],
                m["created_at"],
            ),
        )
    )
    assert decrypted[0]["plaintext"] == "Hello Bob"
    assert decrypted[0]["decryption_ok"] is True


def test_zero_emojis_in_source() -> None:
    from pathlib import Path

    pkg_dir = Path(__file__).resolve().parent.parent / "intrasocial"
    for py_file in pkg_dir.glob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        # Ensure all source strings stay strictly within Basic Multilingual Plane without emoji blocks
        for ch in text:
            assert ord(ch) < 0x2600, f"Unexpected symbol/emoji U+{ord(ch):04X} in {py_file.name}"

