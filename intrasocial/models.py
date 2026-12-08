"""OOP domain models for IntraSocial."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping


class Role(str, Enum):
    """User authorization roles in increasing privilege order."""

    MEMBER = "member"
    MODERATOR = "moderator"
    ADMIN = "admin"

    @classmethod
    def hierarchy(cls) -> dict[Role, int]:
        return {cls.MEMBER: 1, cls.MODERATOR: 2, cls.ADMIN: 3}

    def has_at_least(self, required: Role) -> bool:
        ranks = self.hierarchy()
        return ranks[self] >= ranks[required]


class BaseEntity:
    """Base domain entity providing shared identity, timestamps, and serialization."""

    def __init__(self, entity_id: int | None = None, created_at: str | None = None) -> None:
        self.id = entity_id
        self.created_at = created_at or self.utc_now_iso()

    @staticmethod
    def utc_now_iso() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def require_non_empty(value: str, field_name: str, max_length: int) -> str:
        cleaned = (value or "").strip()
        if not cleaned:
            raise ValueError(f"{field_name} cannot be empty.")
        if len(cleaned) > max_length:
            raise ValueError(f"{field_name} exceeds maximum length of {max_length} characters.")
        return cleaned

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "created_at": self.created_at}


class User(BaseEntity):
    """Represents an internal network user with role and E2EE public-key metadata."""

    USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")

    def __init__(
        self,
        username: str,
        display_name: str,
        department: str = "General",
        bio: str = "",
        role: Role | str = Role.MEMBER,
        public_key_b64: str = "",
        encrypted_private_key_b64: str = "",
        key_salt_b64: str = "",
        key_nonce_b64: str = "",
        is_active: bool = True,
        entity_id: int | None = None,
        created_at: str | None = None,
    ) -> None:
        super().__init__(entity_id=entity_id, created_at=created_at)
        self.username = self._validate_username(username)
        self.display_name = self.require_non_empty(display_name, "Display name", 80)
        self.department = (department or "General").strip()[:60] or "General"
        self.bio = (bio or "").strip()[:300]
        self.role = role if isinstance(role, Role) else Role(role)
        self.public_key_b64 = public_key_b64
        self.encrypted_private_key_b64 = encrypted_private_key_b64
        self.key_salt_b64 = key_salt_b64
        self.key_nonce_b64 = key_nonce_b64
        self.is_active = bool(is_active)

    @classmethod
    def _validate_username(cls, username: str) -> str:
        cleaned = (username or "").strip().lower()
        if not cls.USERNAME_PATTERN.match(cleaned):
            raise ValueError(
                "Username must be 3-32 characters and contain only letters, digits, '.', '_', or '-'."
            )
        return cleaned

    def can_moderate(self) -> bool:
        return self.is_active and self.role.has_at_least(Role.MODERATOR)

    def can_admin(self) -> bool:
        return self.is_active and self.role.has_at_least(Role.ADMIN)

    def has_e2ee_keys(self) -> bool:
        return bool(self.public_key_b64 and self.encrypted_private_key_b64)

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize public profile fields without encrypted private key material."""
        data = super().to_dict()
        data.update(
            {
                "username": self.username,
                "display_name": self.display_name,
                "department": self.department,
                "bio": self.bio,
                "role": self.role.value,
                "public_key_b64": self.public_key_b64,
                "is_active": self.is_active,
            }
        )
        return data

    def to_auth_dict(self) -> dict[str, Any]:
        """Serialize authenticated user profile including encrypted private key bundle."""
        data = self.to_public_dict()
        data.update(
            {
                "encrypted_private_key_b64": self.encrypted_private_key_b64,
                "key_salt_b64": self.key_salt_b64,
                "key_nonce_b64": self.key_nonce_b64,
            }
        )
        return data

    def to_dict(self) -> dict[str, Any]:
        return self.to_public_dict()

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> User:
        return cls(
            entity_id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            department=row["department"],
            bio=row["bio"],
            role=Role(row["role"]),
            public_key_b64=row["public_key_b64"],
            encrypted_private_key_b64=row["encrypted_private_key_b64"],
            key_salt_b64=row["key_salt_b64"],
            key_nonce_b64=row["key_nonce_b64"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )


class Post(BaseEntity):
    """Represents a feed post or announcement inside the organization."""

    VALID_CATEGORIES = ("General", "Announcement", "Engineering", "Operations", "Event")

    def __init__(
        self,
        author_id: int,
        title: str,
        content: str,
        category: str = "General",
        author_username: str = "",
        author_display_name: str = "",
        likes_count: int = 0,
        comments_count: int = 0,
        liked_by_me: bool = False,
        is_pinned: bool = False,
        source: str = "web",
        entity_id: int | None = None,
        created_at: str | None = None,
    ) -> None:
        super().__init__(entity_id=entity_id, created_at=created_at)
        self.author_id = int(author_id)
        self.title = self.require_non_empty(title, "Post title", 140)
        self.content = self.require_non_empty(content, "Post content", 4000)
        cleaned_cat = (category or "General").strip()
        self.category = cleaned_cat if cleaned_cat in self.VALID_CATEGORIES else "General"
        self.author_username = author_username
        self.author_display_name = author_display_name
        self.likes_count = int(likes_count)
        self.comments_count = int(comments_count)
        self.liked_by_me = bool(liked_by_me)
        self.is_pinned = bool(is_pinned)
        self.source = (source or "web").strip()[:64]

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data.update(
            {
                "author_id": self.author_id,
                "author_username": self.author_username,
                "author_display_name": self.author_display_name,
                "title": self.title,
                "content": self.content,
                "category": self.category,
                "likes_count": self.likes_count,
                "comments_count": self.comments_count,
                "liked_by_me": self.liked_by_me,
                "is_pinned": self.is_pinned,
                "source": self.source,
            }
        )
        return data

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> Post:
        return cls(
            entity_id=row["id"],
            author_id=row["author_id"],
            author_username=row["author_username"],
            author_display_name=row["author_display_name"],
            title=row["title"],
            content=row["content"],
            category=row["category"],
            likes_count=row["likes_count"],
            comments_count=row["comments_count"],
            liked_by_me=bool(row["liked_by_me"]) if "liked_by_me" in row.keys() else False,
            is_pinned=bool(row["is_pinned"]),
            source=row["source"],
            created_at=row["created_at"],
        )


class Comment(BaseEntity):
    """Represents a comment attached to a Post."""

    def __init__(
        self,
        post_id: int,
        author_id: int,
        content: str,
        author_username: str = "",
        author_display_name: str = "",
        entity_id: int | None = None,
        created_at: str | None = None,
    ) -> None:
        super().__init__(entity_id=entity_id, created_at=created_at)
        self.post_id = int(post_id)
        self.author_id = int(author_id)
        self.content = self.require_non_empty(content, "Comment", 1500)
        self.author_username = author_username
        self.author_display_name = author_display_name

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data.update(
            {
                "post_id": self.post_id,
                "author_id": self.author_id,
                "author_username": self.author_username,
                "author_display_name": self.author_display_name,
                "content": self.content,
            }
        )
        return data

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> Comment:
        return cls(
            entity_id=row["id"],
            post_id=row["post_id"],
            author_id=row["author_id"],
            author_username=row["author_username"],
            author_display_name=row["author_display_name"],
            content=row["content"],
            created_at=row["created_at"],
        )


class Message(BaseEntity):
    """Represents an end-to-end encrypted direct message relayed by the server.

    Plaintext content is never persisted or transmitted to the server.
    """

    def __init__(
        self,
        sender_id: int,
        recipient_id: int,
        ciphertext_b64: str,
        nonce_b64: str,
        salt_b64: str,
        sender_public_key_b64: str,
        sender_username: str = "",
        recipient_username: str = "",
        is_read: bool = False,
        entity_id: int | None = None,
        created_at: str | None = None,
    ) -> None:
        super().__init__(entity_id=entity_id, created_at=created_at)
        self.sender_id = int(sender_id)
        self.recipient_id = int(recipient_id)
        if self.sender_id == self.recipient_id:
            raise ValueError("Sender and recipient must be different users.")
        self.ciphertext_b64 = self.require_non_empty(ciphertext_b64, "Ciphertext", 32768)
        self.nonce_b64 = self.require_non_empty(nonce_b64, "Nonce", 128)
        self.salt_b64 = self.require_non_empty(salt_b64, "Salt", 128)
        self.sender_public_key_b64 = self.require_non_empty(
            sender_public_key_b64, "Sender public key", 256
        )
        self.sender_username = sender_username
        self.recipient_username = recipient_username
        self.is_read = bool(is_read)

    def to_dict(self) -> dict[str, Any]:
        data = super().to_dict()
        data.update(
            {
                "sender_id": self.sender_id,
                "recipient_id": self.recipient_id,
                "sender_username": self.sender_username,
                "recipient_username": self.recipient_username,
                "ciphertext_b64": self.ciphertext_b64,
                "nonce_b64": self.nonce_b64,
                "salt_b64": self.salt_b64,
                "sender_public_key_b64": self.sender_public_key_b64,
                "is_read": self.is_read,
            }
        )
        return data

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> Message:
        return cls(
            entity_id=row["id"],
            sender_id=row["sender_id"],
            recipient_id=row["recipient_id"],
            sender_username=row["sender_username"],
            recipient_username=row["recipient_username"],
            ciphertext_b64=row["ciphertext_b64"],
            nonce_b64=row["nonce_b64"],
            salt_b64=row["salt_b64"],
            sender_public_key_b64=row["sender_public_key_b64"],
            is_read=bool(row["is_read"]),
            created_at=row["created_at"],
        )
