"""FastAPI REST API for IntraSocial."""

from __future__ import annotations

import hmac
import socket
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from intrasocial import __version__
from intrasocial.config import Settings, get_settings
from intrasocial.database import Database
from intrasocial.decorators import (
    AuthenticationError,
    AuthorizationError,
    RateLimitError,
    audit_action,
    rate_limit,
    require_auth,
    require_role,
)
from intrasocial.models import Role, User
from intrasocial.security import (
    create_access_token,
    encrypt_private_key,
    generate_x25519_keypair,
    hash_password,
    key_fingerprint,
    verify_access_token,
    verify_password,
)


def detect_lan_ip() -> str:
    """Best-effort detection of the host's LAN IPv4 address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


# --- Request Schemas ---


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    display_name: str = Field(..., min_length=1, max_length=80)
    password: str = Field(..., min_length=8, max_length=128)
    department: str = Field(default="General", max_length=60)
    bio: str = Field(default="", max_length=300)
    public_key_b64: str | None = None
    encrypted_private_key_b64: str | None = None
    key_salt_b64: str | None = None
    key_nonce_b64: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str


class ProfileUpdateRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=80)
    department: str = Field(default="General", max_length=60)
    bio: str = Field(default="", max_length=300)


class RoleUpdateRequest(BaseModel):
    role: Role


class StatusUpdateRequest(BaseModel):
    is_active: bool


class CreatePostRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=4000)
    category: str = Field(default="General", max_length=40)
    is_pinned: bool = False


class CreateCommentRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1500)


class SendEncryptedMessageRequest(BaseModel):
    recipient_id: int
    ciphertext_b64: str
    nonce_b64: str
    salt_b64: str
    sender_public_key_b64: str
    created_at: str


class IntegrationAnnounceRequest(BaseModel):
    source_name: str = Field(..., min_length=1, max_length=60)
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=4000)
    category: str = Field(default="Announcement", max_length=40)
    pin: bool = False


# --- Decorator-Protected Service Layer ---


@require_auth
@rate_limit(max_calls=30, window_seconds=60)
@audit_action("create_post")
async def svc_create_post(
    db: Database,
    current_user: User,
    payload: CreatePostRequest,
) -> dict[str, Any]:
    can_pin = payload.is_pinned and current_user.can_moderate()
    post = await db.create_post(
        author_id=int(current_user.id),  # type: ignore[arg-type]
        title=payload.title,
        content=payload.content,
        category=payload.category,
        is_pinned=can_pin,
        source="web",
    )
    return post.to_dict()


@require_role(Role.MODERATOR, Role.ADMIN)
@audit_action("toggle_pin_post")
async def svc_toggle_pin(
    db: Database,
    current_user: User,
    post_id: int,
) -> dict[str, Any]:
    existing = await db.get_post(post_id, viewer_id=int(current_user.id))  # type: ignore[arg-type]
    if existing is None:
        raise HTTPException(status_code=404, detail="Post not found.")
    updated = await db.set_post_pinned(
        post_id, not existing.is_pinned, viewer_id=int(current_user.id)  # type: ignore[arg-type]
    )
    return updated.to_dict()  # type: ignore[union-attr]


@require_auth
@audit_action("delete_post")
async def svc_delete_post(
    db: Database,
    current_user: User,
    post_id: int,
) -> dict[str, Any]:
    existing = await db.get_post(post_id, viewer_id=int(current_user.id))  # type: ignore[arg-type]
    if existing is None:
        raise HTTPException(status_code=404, detail="Post not found.")
    if existing.author_id != current_user.id and not current_user.can_moderate():
        raise AuthorizationError("Only the author or a moderator can delete this post.")
    await db.delete_post(post_id)
    return {"deleted": True, "post_id": post_id}


@require_role(Role.ADMIN)
@audit_action("update_user_role")
async def svc_update_user_role(
    db: Database,
    current_user: User,
    target_user_id: int,
    new_role: Role,
) -> dict[str, Any]:
    if current_user.id == target_user_id and new_role != Role.ADMIN:
        raise ValueError("Admins cannot demote their own active admin account.")
    updated = await db.update_user_role(target_user_id, new_role)
    if updated is None:
        raise HTTPException(status_code=404, detail="Target user not found.")
    return updated.to_public_dict()


@require_role(Role.ADMIN)
@audit_action("update_user_status")
async def svc_update_user_status(
    db: Database,
    current_user: User,
    target_user_id: int,
    is_active: bool,
) -> dict[str, Any]:
    if current_user.id == target_user_id and not is_active:
        raise ValueError("Admins cannot deactivate their own account.")
    updated = await db.set_user_active(target_user_id, is_active)
    if updated is None:
        raise HTTPException(status_code=404, detail="Target user not found.")
    return updated.to_public_dict()


@require_role(Role.ADMIN)
async def svc_get_admin_integrations(
    db: Database,
    current_user: User,
    settings: Settings,
) -> dict[str, Any]:
    _ = current_user
    logs = await db.list_integration_logs(limit=25)
    return {
        "integration_api_key": settings.integration_api_key,
        "webhook_endpoint": "/api/v1/integrations/announce",
        "summary_endpoint": "/api/v1/integrations/feed-summary",
        "logs": logs,
    }


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = custom_settings or get_settings()
    db = Database(settings.db_path)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await db.initialize()
        yield

    app = FastAPI(
        title="IntraSocial LAN API",
        version=__version__,
        description="Internal LAN social media and E2EE messaging REST API.",
        lifespan=lifespan,
    )
    app.state.db = db
    app.state.settings = settings

    # --- Global Exception Handlers for Decorators & Validation ---

    @app.exception_handler(AuthenticationError)
    async def _auth_err_handler(_request: Request, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"detail": str(exc)})

    @app.exception_handler(AuthorizationError)
    async def _authz_err_handler(_request: Request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content={"detail": str(exc)})

    @app.exception_handler(RateLimitError)
    async def _rate_err_handler(_request: Request, exc: RateLimitError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, content={"detail": str(exc)}
        )

    @app.exception_handler(ValueError)
    async def _value_err_handler(_request: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"detail": str(exc)})

    # --- Dependencies ---

    async def get_current_user(
        authorization: str | None = Header(default=None),
    ) -> User:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise AuthenticationError("Missing or invalid Authorization header.")
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = verify_access_token(token, settings.token_secret)
            user_id = int(payload["sub"])
        except Exception as exc:
            raise AuthenticationError(str(exc)) from exc

        user = await db.get_user_by_id(user_id)
        if user is None or not user.is_active:
            raise AuthenticationError("Account is unavailable or deactivated.")
        return user

    def verify_integration_key(x_integration_key: str | None = Header(default=None)) -> str:
        if not x_integration_key or not hmac.compare_digest(
            x_integration_key.strip(), settings.integration_api_key
        ):
            raise AuthorizationError("Invalid or missing X-Integration-Key header.")
        return x_integration_key.strip()

    # --- Health & Discovery ---

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        user_count = await db.count_users()
        return {
            "status": "ok",
            "version": __version__,
            "lan_ip": detect_lan_ip(),
            "api_port": settings.api_port,
            "ui_port": settings.ui_port,
            "registered_users": user_count,
        }

    # --- Authentication & Profile ---

    @app.post("/api/v1/auth/register", status_code=status.HTTP_201_CREATED)
    @rate_limit(max_calls=15, window_seconds=60)
    async def register(request: Request, body: RegisterRequest) -> dict[str, Any]:
        _ = request
        existing = await db.get_user_with_hash_by_username(body.username)
        if existing is not None:
            raise HTTPException(status_code=409, detail="Username is already taken.")

        pw_hash = hash_password(body.password)
        if (
            body.public_key_b64
            and body.encrypted_private_key_b64
            and body.key_salt_b64
            and body.key_nonce_b64
        ):
            pub_b64 = body.public_key_b64
            enc_priv = body.encrypted_private_key_b64
            salt_b64 = body.key_salt_b64
            nonce_b64 = body.key_nonce_b64
        else:
            raw_priv, pub_b64 = generate_x25519_keypair()
            enc_priv, salt_b64, nonce_b64 = encrypt_private_key(raw_priv, body.password)

        user = await db.create_user(
            username=body.username,
            display_name=body.display_name,
            department=body.department,
            bio=body.bio,
            password_hash=pw_hash,
            public_key_b64=pub_b64,
            encrypted_private_key_b64=enc_priv,
            key_salt_b64=salt_b64,
            key_nonce_b64=nonce_b64,
        )
        token = create_access_token(
            user_id=int(user.id),  # type: ignore[arg-type]
            username=user.username,
            role=user.role.value,
            secret=settings.token_secret,
            ttl_seconds=settings.token_ttl_seconds,
        )
        return {"access_token": token, "token_type": "bearer", "user": user.to_auth_dict()}

    @app.post("/api/v1/auth/login")
    @rate_limit(max_calls=20, window_seconds=60)
    async def login(request: Request, body: LoginRequest) -> dict[str, Any]:
        _ = request
        record = await db.get_user_with_hash_by_username(body.username)
        if record is None:
            raise AuthenticationError("Invalid username or password.")
        user, stored_hash = record
        if not user.is_active:
            raise AuthorizationError("This account has been deactivated by an administrator.")
        if not verify_password(body.password, stored_hash):
            raise AuthenticationError("Invalid username or password.")

        token = create_access_token(
            user_id=int(user.id),  # type: ignore[arg-type]
            username=user.username,
            role=user.role.value,
            secret=settings.token_secret,
            ttl_seconds=settings.token_ttl_seconds,
        )
        return {"access_token": token, "token_type": "bearer", "user": user.to_auth_dict()}

    @app.get("/api/v1/auth/me")
    async def get_me(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        data = current_user.to_auth_dict()
        data["key_fingerprint"] = key_fingerprint(current_user.public_key_b64)
        return data

    # --- Users & Directory ---

    @app.get("/api/v1/users")
    async def list_users(
        search: str = Query(default="", max_length=60),
        include_inactive: bool = Query(default=False),
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        allow_inactive = include_inactive and current_user.can_admin()
        users = await db.list_users(search=search, include_inactive=allow_inactive)
        items = []
        for u in users:
            entry = u.to_public_dict()
            entry["key_fingerprint"] = key_fingerprint(u.public_key_b64)
            items.append(entry)
        return {"items": items}

    @app.patch("/api/v1/users/me")
    async def update_my_profile(
        body: ProfileUpdateRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        updated = await db.update_user_profile(
            user_id=int(current_user.id),  # type: ignore[arg-type]
            display_name=body.display_name,
            department=body.department,
            bio=body.bio,
        )
        return updated.to_auth_dict()  # type: ignore[union-attr]

    @app.get("/api/v1/users/{user_id}/public-key")
    async def get_user_public_key(
        user_id: int,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        _ = current_user
        target = await db.get_user_by_id(user_id)
        if target is None or not target.is_active:
            raise HTTPException(status_code=404, detail="User not found.")
        return {
            "user_id": target.id,
            "username": target.username,
            "display_name": target.display_name,
            "public_key_b64": target.public_key_b64,
            "fingerprint": key_fingerprint(target.public_key_b64),
        }

    # --- Admin Controls ---

    @app.patch("/api/v1/admin/users/{user_id}/role")
    async def admin_update_role(
        user_id: int,
        body: RoleUpdateRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await svc_update_user_role(db, current_user, user_id, body.role)

    @app.patch("/api/v1/admin/users/{user_id}/status")
    async def admin_update_status(
        user_id: int,
        body: StatusUpdateRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await svc_update_user_status(db, current_user, user_id, body.is_active)

    @app.get("/api/v1/admin/integrations")
    async def admin_integrations(
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await svc_get_admin_integrations(db, current_user, settings)

    # --- Feed, Posts & Comments ---

    @app.get("/api/v1/posts")
    async def list_posts(
        cursor: int | None = Query(default=None),
        limit: int = Query(default=10, ge=1, le=50),
        category: str = Query(default="All"),
        search: str = Query(default="", max_length=100),
        pinned_only: bool = Query(default=False),
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        posts, next_cursor = await db.list_posts_page(
            viewer_id=int(current_user.id),  # type: ignore[arg-type]
            cursor=cursor,
            limit=limit,
            category=category,
            search=search,
            pinned_only=pinned_only,
        )
        return {
            "items": [p.to_dict() for p in posts],
            "next_cursor": next_cursor,
        }

    @app.post("/api/v1/posts", status_code=status.HTTP_201_CREATED)
    async def create_post(
        body: CreatePostRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await svc_create_post(db, current_user, body)

    @app.post("/api/v1/posts/{post_id}/like")
    async def toggle_post_like(
        post_id: int,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        post = await db.get_post(post_id, viewer_id=int(current_user.id))  # type: ignore[arg-type]
        if post is None:
            raise HTTPException(status_code=404, detail="Post not found.")
        liked, count = await db.toggle_like(post_id, int(current_user.id))  # type: ignore[arg-type]
        return {"post_id": post_id, "liked": liked, "likes_count": count}

    @app.post("/api/v1/posts/{post_id}/pin")
    async def toggle_post_pin(
        post_id: int,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await svc_toggle_pin(db, current_user, post_id)

    @app.delete("/api/v1/posts/{post_id}")
    async def delete_post(
        post_id: int,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await svc_delete_post(db, current_user, post_id)

    @app.get("/api/v1/posts/{post_id}/comments")
    async def list_comments(
        post_id: int,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        _ = current_user
        comments = await db.list_comments(post_id)
        return {"items": [c.to_dict() for c in comments]}

    @app.post("/api/v1/posts/{post_id}/comments", status_code=status.HTTP_201_CREATED)
    async def add_comment(
        post_id: int,
        body: CreateCommentRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        post = await db.get_post(post_id, viewer_id=int(current_user.id))  # type: ignore[arg-type]
        if post is None:
            raise HTTPException(status_code=404, detail="Post not found.")
        comment = await db.create_comment(
            post_id=post_id,
            author_id=int(current_user.id),  # type: ignore[arg-type]
            content=body.content,
        )
        return comment.to_dict()

    # --- End-to-End Encrypted Direct Messaging Relay ---

    @app.post("/api/v1/messages", status_code=status.HTTP_201_CREATED)
    @rate_limit(max_calls=60, window_seconds=60)
    async def send_encrypted_message(
        body: SendEncryptedMessageRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        recipient = await db.get_user_by_id(body.recipient_id)
        if recipient is None or not recipient.is_active:
            raise HTTPException(status_code=404, detail="Recipient not found.")
        msg = await db.store_encrypted_message(
            sender_id=int(current_user.id),  # type: ignore[arg-type]
            recipient_id=body.recipient_id,
            ciphertext_b64=body.ciphertext_b64,
            nonce_b64=body.nonce_b64,
            salt_b64=body.salt_b64,
            sender_public_key_b64=body.sender_public_key_b64,
            created_at=body.created_at,
        )
        return msg.to_dict()

    @app.get("/api/v1/messages/unread")
    async def unread_summary(
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await db.get_unread_counts(int(current_user.id))  # type: ignore[arg-type]

    @app.get("/api/v1/messages/{peer_id}")
    async def get_conversation(
        peer_id: int,
        limit: int = Query(default=50, ge=1, le=200),
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        peer = await db.get_user_by_id(peer_id)
        if peer is None:
            raise HTTPException(status_code=404, detail="Conversation peer not found.")
        messages = await db.list_conversation_messages(
            user_id=int(current_user.id),  # type: ignore[arg-type]
            peer_id=peer_id,
            limit=limit,
        )
        return {
            "peer": peer.to_public_dict(),
            "items": [m.to_dict() for m in messages],
        }

    # --- External LAN Integrations ---

    @app.post("/api/v1/integrations/announce", status_code=status.HTTP_201_CREATED)
    async def integration_announce(
        body: IntegrationAnnounceRequest,
        _api_key: str = Depends(verify_integration_key),
    ) -> dict[str, Any]:
        users = await db.list_users(include_inactive=False)
        admins = [u for u in users if u.role == Role.ADMIN]
        poster = admins[0] if admins else (users[0] if users else None)
        if poster is None:
            raise HTTPException(
                status_code=409,
                detail="No active users registered yet. Register an initial admin user first.",
            )
        post = await db.create_post(
            author_id=int(poster.id),  # type: ignore[arg-type]
            title=body.title,
            content=body.content,
            category=body.category,
            is_pinned=body.pin,
            source=f"integration:{body.source_name.strip()}",
        )
        await db.log_integration_event(
            source_name=body.source_name.strip(),
            event_type="announce",
            post_id=post.id,
        )
        return post.to_dict()

    @app.get("/api/v1/integrations/feed-summary")
    async def integration_feed_summary(
        limit: int = Query(default=10, ge=1, le=25),
        _api_key: str = Depends(verify_integration_key),
    ) -> dict[str, Any]:
        posts, _ = await db.list_posts_page(viewer_id=0, cursor=None, limit=limit)
        return {
            "count": len(posts),
            "items": [
                {
                    "id": p.id,
                    "title": p.title,
                    "category": p.category,
                    "author_username": p.author_username,
                    "likes_count": p.likes_count,
                    "comments_count": p.comments_count,
                    "source": p.source,
                    "created_at": p.created_at,
                }
                for p in posts
            ],
        }

    return app


app = create_app()
