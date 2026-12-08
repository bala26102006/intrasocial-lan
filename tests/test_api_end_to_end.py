"""End-to-end API integration tests for IntraSocial."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from intrasocial.api import create_app
from intrasocial.config import Settings
from intrasocial.models import BaseEntity
from intrasocial.security import (
    decrypt_direct_message,
    decrypt_private_key,
    encrypt_direct_message,
    encrypt_private_key,
    generate_x25519_keypair,
)


def test_full_end_to_end_workflow(tmp_path: Path) -> None:
    asyncio.run(_run_end_to_end(tmp_path))


async def _run_end_to_end(tmp_path: Path) -> None:
    db_file = tmp_path / "test_intrasocial.db"
    settings = Settings(
        db_path=db_file,
        token_secret="unit-test-token-secret-123456",
        integration_api_key="unit-test-integration-key-123",
    )
    app = create_app(settings)
    await app.state.db.initialize()

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Health check
        health_res = await client.get("/api/v1/health")
        assert health_res.status_code == 200
        assert health_res.json()["status"] == "ok"

        # 2. Register first user (becomes Admin) with client-generated E2EE keys
        a_priv, a_pub = generate_x25519_keypair()
        a_enc, a_salt, a_nonce = encrypt_private_key(a_priv, "AdminPass123!")
        reg_admin = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "alice",
                "display_name": "Alice Admin",
                "password": "AdminPass123!",
                "department": "Platform",
                "bio": "Systems Lead",
                "public_key_b64": a_pub,
                "encrypted_private_key_b64": a_enc,
                "key_salt_b64": a_salt,
                "key_nonce_b64": a_nonce,
            },
        )
        assert reg_admin.status_code == 201
        admin_data = reg_admin.json()
        assert admin_data["user"]["role"] == "admin"
        admin_headers = {"Authorization": f"Bearer {admin_data['access_token']}"}

        # 3. Register second user (becomes Member)
        b_priv, b_pub = generate_x25519_keypair()
        b_enc, b_salt, b_nonce = encrypt_private_key(b_priv, "MemberPass123!")
        reg_member = await client.post(
            "/api/v1/auth/register",
            json={
                "username": "bob",
                "display_name": "Bob Engineer",
                "password": "MemberPass123!",
                "department": "Engineering",
                "bio": "Backend Dev",
                "public_key_b64": b_pub,
                "encrypted_private_key_b64": b_enc,
                "key_salt_b64": b_salt,
                "key_nonce_b64": b_nonce,
            },
        )
        assert reg_member.status_code == 201
        member_data = reg_member.json()
        assert member_data["user"]["role"] == "member"
        member_headers = {"Authorization": f"Bearer {member_data['access_token']}"}
        alice_id = admin_data["user"]["id"]
        bob_id = member_data["user"]["id"]

        # 4. Verify RBAC: member cannot access admin integrations or role changes
        denied = await client.get("/api/v1/admin/integrations", headers=member_headers)
        assert denied.status_code == 403

        # 5. Create posts, like, comment, and paginate feed
        p1 = await client.post(
            "/api/v1/posts",
            headers=admin_headers,
            json={
                "title": "Welcome to IntraSocial",
                "content": "Internal LAN feed is active.",
                "category": "Announcement",
                "is_pinned": True,
            },
        )
        assert p1.status_code == 201
        post_id = p1.json()["id"]

        like_res = await client.post(f"/api/v1/posts/{post_id}/like", headers=member_headers)
        assert like_res.status_code == 200
        assert like_res.json()["likes_count"] == 1

        cmt_res = await client.post(
            f"/api/v1/posts/{post_id}/comments",
            headers=member_headers,
            json={"content": "Verified access from engineering subnet."},
        )
        assert cmt_res.status_code == 201

        # 6. Concurrent async requests via asyncio.gather
        feed_res, users_res, unread_res = await asyncio.gather(
            client.get("/api/v1/posts", headers=member_headers),
            client.get("/api/v1/users", headers=member_headers),
            client.get("/api/v1/messages/unread", headers=member_headers),
        )
        assert feed_res.status_code == 200
        assert len(feed_res.json()["items"]) == 1
        assert feed_res.json()["items"][0]["comments_count"] == 1
        assert len(users_res.json()["items"]) == 2
        assert unread_res.json()["total_unread"] == 0

        # 7. End-to-End Encrypted DM from Alice to Bob
        bob_key_res = await client.get(f"/api/v1/users/{bob_id}/public-key", headers=admin_headers)
        assert bob_key_res.status_code == 200
        ts = BaseEntity.utc_now_iso()
        secret_msg = "Meet in server room B at 14:00."
        envelope = encrypt_direct_message(
            sender_private_bytes=a_priv,
            recipient_public_key_b64=bob_key_res.json()["public_key_b64"],
            plaintext=secret_msg,
            sender_id=alice_id,
            recipient_id=bob_id,
            timestamp_iso=ts,
        )
        envelope["recipient_id"] = bob_id
        envelope["created_at"] = ts

        dm_send = await client.post("/api/v1/messages", headers=admin_headers, json=envelope)
        assert dm_send.status_code == 201
        assert secret_msg not in dm_send.text

        # Bob checks unread count, fetches thread, unlocks his private key, and decrypts
        bob_unread = await client.get("/api/v1/messages/unread", headers=member_headers)
        assert bob_unread.json()["total_unread"] == 1

        bob_login = await client.post(
            "/api/v1/auth/login",
            json={"username": "bob", "password": "MemberPass123!"},
        )
        assert bob_login.status_code == 200
        bob_user = bob_login.json()["user"]
        bob_unlocked = decrypt_private_key(
            bob_user["encrypted_private_key_b64"],
            bob_user["key_salt_b64"],
            bob_user["key_nonce_b64"],
            "MemberPass123!",
        )

        thread_res = await client.get(f"/api/v1/messages/{alice_id}", headers=member_headers)
        assert thread_res.status_code == 200
        msg_item = thread_res.json()["items"][0]
        decrypted = decrypt_direct_message(
            my_private_bytes=bob_unlocked,
            peer_public_key_b64=thread_res.json()["peer"]["public_key_b64"],
            ciphertext_b64=msg_item["ciphertext_b64"],
            nonce_b64=msg_item["nonce_b64"],
            salt_b64=msg_item["salt_b64"],
            sender_id=msg_item["sender_id"],
            recipient_id=msg_item["recipient_id"],
            timestamp_iso=msg_item["created_at"],
        )
        assert decrypted == secret_msg

        # 8. External integration webhook endpoint
        ext_res = await client.post(
            "/api/v1/integrations/announce",
            headers={"X-Integration-Key": settings.integration_api_key},
            json={
                "source_name": "BuildBot",
                "title": "Nightly Build Passed",
                "content": "All 42 integration checks passed.",
                "category": "Engineering",
                "pin": False,
            },
        )
        assert ext_res.status_code == 201
        assert ext_res.json()["source"] == "integration:BuildBot"

        summary_res = await client.get(
            "/api/v1/integrations/feed-summary",
            headers={"X-Integration-Key": settings.integration_api_key},
        )
        assert summary_res.status_code == 200
        assert summary_res.json()["count"] == 2
