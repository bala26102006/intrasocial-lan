"""Async HTTP API client using httpx and asyncio.gather for concurrent requests."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from intrasocial.security import encrypt_private_key, generate_x25519_keypair


def run_async(coro: Any) -> Any:
    """Execute an async coroutine safely from Streamlit's synchronous thread."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # Fallback if an event loop is already active in the current thread.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class APIError(Exception):
    """Raised when the REST API returns a non-success response."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class AsyncIntraSocialClient:
    """Concurrent async client for communicating with the IntraSocial FastAPI backend."""

    def __init__(self, base_url: str, token: str | None = None, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout) as client:
            resp = await client.request(
                method,
                path,
                headers=self._headers(),
                params=params,
                json=json_body,
            )
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text or f"HTTP {resp.status_code}"
            raise APIError(resp.status_code, str(detail))
        return resp.json()

    async def health(self) -> dict[str, Any]:
        return await self._request("GET", "/api/v1/health")

    async def register(
        self,
        username: str,
        display_name: str,
        password: str,
        department: str,
        bio: str,
    ) -> tuple[dict[str, Any], bytes]:
        """Generate X25519 keys client-side, encrypt private key, and register via API."""
        raw_priv, pub_b64 = generate_x25519_keypair()
        enc_priv, salt_b64, nonce_b64 = encrypt_private_key(raw_priv, password)
        payload = await self._request(
            "POST",
            "/api/v1/auth/register",
            json_body={
                "username": username,
                "display_name": display_name,
                "password": password,
                "department": department,
                "bio": bio,
                "public_key_b64": pub_b64,
                "encrypted_private_key_b64": enc_priv,
                "key_salt_b64": salt_b64,
                "key_nonce_b64": nonce_b64,
            },
        )
        return payload, raw_priv

    async def login(self, username: str, password: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": username, "password": password},
        )

    async def fetch_workspace_snapshot(
        self,
        category: str = "All",
        search: str = "",
        limit: int = 10,
    ) -> dict[str, Any]:
        """Concurrently fetch user profile, feed page, directory, unread counts, and health."""
        me_task = self._request("GET", "/api/v1/auth/me")
        feed_task = self._request(
            "GET",
            "/api/v1/posts",
            params={"category": category, "search": search, "limit": limit},
        )
        users_task = self._request("GET", "/api/v1/users")
        unread_task = self._request("GET", "/api/v1/messages/unread")
        health_task = self._request("GET", "/api/v1/health")

        me, feed, users, unread, health = await asyncio.gather(
            me_task,
            feed_task,
            users_task,
            unread_task,
            health_task,
        )
        return {
            "me": me,
            "feed": feed,
            "users": users.get("items", []),
            "unread": unread,
            "health": health,
        }

    async def fetch_posts_page(
        self,
        cursor: int | None = None,
        limit: int = 10,
        category: str = "All",
        search: str = "",
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit, "category": category, "search": search}
        if cursor is not None:
            params["cursor"] = cursor
        return await self._request("GET", "/api/v1/posts", params=params)

    async def create_post(
        self,
        title: str,
        content: str,
        category: str,
        is_pinned: bool = False,
    ) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/api/v1/posts",
            json_body={
                "title": title,
                "content": content,
                "category": category,
                "is_pinned": is_pinned,
            },
        )

    async def toggle_like(self, post_id: int) -> dict[str, Any]:
        return await self._request("POST", f"/api/v1/posts/{post_id}/like")

    async def toggle_pin(self, post_id: int) -> dict[str, Any]:
        return await self._request("POST", f"/api/v1/posts/{post_id}/pin")

    async def delete_post(self, post_id: int) -> dict[str, Any]:
        return await self._request("DELETE", f"/api/v1/posts/{post_id}")

    async def fetch_comments(self, post_id: int) -> list[dict[str, Any]]:
        data = await self._request("GET", f"/api/v1/posts/{post_id}/comments")
        return data.get("items", [])

    async def add_comment(self, post_id: int, content: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/v1/posts/{post_id}/comments",
            json_body={"content": content},
        )

    async def fetch_conversation_context(self, peer_id: int) -> dict[str, Any]:
        """Concurrently fetch peer public key and encrypted conversation thread."""
        key_task = self._request("GET", f"/api/v1/users/{peer_id}/public-key")
        msgs_task = self._request("GET", f"/api/v1/messages/{peer_id}")
        peer_key, thread = await asyncio.gather(key_task, msgs_task)
        return {"peer_key": peer_key, "thread": thread}

    async def send_encrypted_message(self, envelope: dict[str, Any]) -> dict[str, Any]:
        return await self._request("POST", "/api/v1/messages", json_body=envelope)

    async def update_profile(
        self,
        display_name: str,
        department: str,
        bio: str,
    ) -> dict[str, Any]:
        return await self._request(
            "PATCH",
            "/api/v1/users/me",
            json_body={
                "display_name": display_name,
                "department": department,
                "bio": bio,
            },
        )

    async def list_all_users(self, include_inactive: bool = False) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            "/api/v1/users",
            params={"include_inactive": str(include_inactive).lower()},
        )
        return data.get("items", [])

    async def update_user_role(self, user_id: int, role: str) -> dict[str, Any]:
        return await self._request(
            "PATCH",
            f"/api/v1/admin/users/{user_id}/role",
            json_body={"role": role},
        )

    async def update_user_status(self, user_id: int, is_active: bool) -> dict[str, Any]:
        return await self._request(
            "PATCH",
            f"/api/v1/admin/users/{user_id}/status",
            json_body={"is_active": is_active},
        )

    async def get_admin_integrations(self) -> dict[str, Any]:
        return await self._request("GET", "/api/v1/admin/integrations")
