"""Async SQLite database layer for IntraSocial."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import aiosqlite

from intrasocial.models import BaseEntity, Comment, Message, Post, Role, User


class Database:
    """Async repository wrapping aiosqlite connections and parameterized queries."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[aiosqlite.Connection]:
        conn = await aiosqlite.connect(self.db_path)
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA foreign_keys = ON;")
        await conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            await conn.commit()
        except Exception:
            await conn.rollback()
            raise
        finally:
            await conn.close()

    async def initialize(self) -> None:
        """Create database tables and indexes if they do not exist."""
        async with self.connect() as conn:
            await conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    department TEXT NOT NULL DEFAULT 'General',
                    bio TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL DEFAULT 'member',
                    password_hash TEXT NOT NULL,
                    public_key_b64 TEXT NOT NULL DEFAULT '',
                    encrypted_private_key_b64 TEXT NOT NULL DEFAULT '',
                    key_salt_b64 TEXT NOT NULL DEFAULT '',
                    key_nonce_b64 TEXT NOT NULL DEFAULT '',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS posts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'General',
                    is_pinned INTEGER NOT NULL DEFAULT 0,
                    source TEXT NOT NULL DEFAULT 'web',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS post_likes (
                    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (post_id, user_id)
                );

                CREATE TABLE IF NOT EXISTS comments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
                    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    ciphertext_b64 TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    salt_b64 TEXT NOT NULL,
                    sender_public_key_b64 TEXT NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS integration_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    post_id INTEGER REFERENCES posts(id) ON DELETE SET NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_posts_id_desc ON posts(id DESC);
                CREATE INDEX IF NOT EXISTS idx_comments_post_id ON comments(post_id, id ASC);
                CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, recipient_id, id DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages(recipient_id, is_read);
                """
            )

    async def count_users(self) -> int:
        async with self.connect() as conn:
            cur = await conn.execute("SELECT COUNT(*) AS cnt FROM users")
            row = await cur.fetchone()
            return int(row["cnt"]) if row else 0

    async def create_user(
        self,
        username: str,
        display_name: str,
        department: str,
        bio: str,
        password_hash: str,
        public_key_b64: str,
        encrypted_private_key_b64: str,
        key_salt_b64: str,
        key_nonce_b64: str,
        role: Role | None = None,
    ) -> User:
        now = BaseEntity.utc_now_iso()
        async with self.connect() as conn:
            cur = await conn.execute("SELECT COUNT(*) AS cnt FROM users")
            row = await cur.fetchone()
            user_count = int(row["cnt"]) if row else 0
            assigned_role = role if role is not None else (Role.ADMIN if user_count == 0 else Role.MEMBER)

            candidate = User(
                username=username,
                display_name=display_name,
                department=department,
                bio=bio,
                role=assigned_role,
                public_key_b64=public_key_b64,
                encrypted_private_key_b64=encrypted_private_key_b64,
                key_salt_b64=key_salt_b64,
                key_nonce_b64=key_nonce_b64,
                is_active=True,
                created_at=now,
            )

            cursor = await conn.execute(
                """
                INSERT INTO users (
                    username, display_name, department, bio, role, password_hash,
                    public_key_b64, encrypted_private_key_b64, key_salt_b64, key_nonce_b64,
                    is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    candidate.username,
                    candidate.display_name,
                    candidate.department,
                    candidate.bio,
                    candidate.role.value,
                    password_hash,
                    candidate.public_key_b64,
                    candidate.encrypted_private_key_b64,
                    candidate.key_salt_b64,
                    candidate.key_nonce_b64,
                    1,
                    candidate.created_at,
                ),
            )
            candidate.id = cursor.lastrowid
            return candidate

    async def get_user_with_hash_by_username(self, username: str) -> tuple[User, str] | None:
        cleaned = (username or "").strip().lower()
        async with self.connect() as conn:
            cur = await conn.execute("SELECT * FROM users WHERE username = ?", (cleaned,))
            row = await cur.fetchone()
            if not row:
                return None
            return User.from_row(row), str(row["password_hash"])

    async def get_user_by_id(self, user_id: int) -> User | None:
        async with self.connect() as conn:
            cur = await conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
            row = await cur.fetchone()
            return User.from_row(row) if row else None

    async def list_users(self, search: str = "", include_inactive: bool = False) -> list[User]:
        query = "SELECT * FROM users WHERE 1=1"
        params: list[Any] = []
        if not include_inactive:
            query += " AND is_active = 1"
        if search.strip():
            like = f"%{search.strip()}%"
            query += " AND (username LIKE ? OR display_name LIKE ? OR department LIKE ?)"
            params.extend([like, like, like])
        query += " ORDER BY display_name ASC, username ASC"
        async with self.connect() as conn:
            cur = await conn.execute(query, params)
            rows = await cur.fetchall()
            return [User.from_row(r) for r in rows]

    async def update_user_profile(
        self,
        user_id: int,
        display_name: str,
        department: str,
        bio: str,
    ) -> User | None:
        cleaned_name = BaseEntity.require_non_empty(display_name, "Display name", 80)
        cleaned_dept = (department or "General").strip()[:60] or "General"
        cleaned_bio = (bio or "").strip()[:300]
        async with self.connect() as conn:
            await conn.execute(
                "UPDATE users SET display_name = ?, department = ?, bio = ? WHERE id = ?",
                (cleaned_name, cleaned_dept, cleaned_bio, user_id),
            )
            cur = await conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
            row = await cur.fetchone()
            return User.from_row(row) if row else None

    async def update_user_role(self, user_id: int, new_role: Role) -> User | None:
        async with self.connect() as conn:
            await conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role.value, user_id))
            cur = await conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
            row = await cur.fetchone()
            return User.from_row(row) if row else None

    async def set_user_active(self, user_id: int, is_active: bool) -> User | None:
        async with self.connect() as conn:
            await conn.execute(
                "UPDATE users SET is_active = ? WHERE id = ?",
                (1 if is_active else 0, user_id),
            )
            cur = await conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
            row = await cur.fetchone()
            return User.from_row(row) if row else None

    async def create_post(
        self,
        author_id: int,
        title: str,
        content: str,
        category: str = "General",
        is_pinned: bool = False,
        source: str = "web",
    ) -> Post:
        post = Post(
            author_id=author_id,
            title=title,
            content=content,
            category=category,
            is_pinned=is_pinned,
            source=source,
        )
        async with self.connect() as conn:
            cur = await conn.execute(
                """
                INSERT INTO posts (author_id, title, content, category, is_pinned, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    post.author_id,
                    post.title,
                    post.content,
                    post.category,
                    1 if post.is_pinned else 0,
                    post.source,
                    post.created_at,
                ),
            )
            post_id = cur.lastrowid
            return await self._fetch_post_by_id(conn, int(post_id), viewer_id=author_id)  # type: ignore[return-value]

    async def _fetch_post_by_id(
        self,
        conn: aiosqlite.Connection,
        post_id: int,
        viewer_id: int,
    ) -> Post | None:
        cur = await conn.execute(
            """
            SELECT
                p.id, p.author_id, p.title, p.content, p.category, p.is_pinned, p.source, p.created_at,
                u.username AS author_username,
                u.display_name AS author_display_name,
                (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes_count,
                (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments_count,
                EXISTS(SELECT 1 FROM post_likes pl2 WHERE pl2.post_id = p.id AND pl2.user_id = ?) AS liked_by_me
            FROM posts p
            JOIN users u ON u.id = p.author_id
            WHERE p.id = ?
            """,
            (viewer_id, post_id),
        )
        row = await cur.fetchone()
        return Post.from_row(row) if row else None

    async def get_post(self, post_id: int, viewer_id: int) -> Post | None:
        async with self.connect() as conn:
            return await self._fetch_post_by_id(conn, post_id, viewer_id)

    async def list_posts_page(
        self,
        viewer_id: int,
        cursor: int | None = None,
        limit: int = 10,
        category: str | None = None,
        search: str | None = None,
        pinned_only: bool = False,
    ) -> tuple[list[Post], int | None]:
        bounded_limit = max(1, min(limit, 50))
        conditions = ["1=1"]
        params: list[Any] = [viewer_id]

        if cursor is not None:
            conditions.append("p.id < ?")
            params.append(cursor)
        if category and category != "All":
            conditions.append("p.category = ?")
            params.append(category)
        if pinned_only:
            conditions.append("p.is_pinned = 1")
        if search and search.strip():
            like = f"%{search.strip()}%"
            conditions.append("(p.title LIKE ? OR p.content LIKE ? OR u.display_name LIKE ?)")
            params.extend([like, like, like])

        where_clause = " AND ".join(conditions)
        params.append(bounded_limit + 1)

        query = f"""
            SELECT
                p.id, p.author_id, p.title, p.content, p.category, p.is_pinned, p.source, p.created_at,
                u.username AS author_username,
                u.display_name AS author_display_name,
                (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes_count,
                (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments_count,
                EXISTS(SELECT 1 FROM post_likes pl2 WHERE pl2.post_id = p.id AND pl2.user_id = ?) AS liked_by_me
            FROM posts p
            JOIN users u ON u.id = p.author_id
            WHERE {where_clause}
            ORDER BY p.id DESC
            LIMIT ?
        """
        async with self.connect() as conn:
            cur = await conn.execute(query, params)
            rows = await cur.fetchall()

        has_more = len(rows) > bounded_limit
        page_rows = rows[:bounded_limit]
        posts = [Post.from_row(r) for r in page_rows]
        next_cursor = posts[-1].id if has_more and posts else None
        return posts, next_cursor

    async def toggle_like(self, post_id: int, user_id: int) -> tuple[bool, int]:
        async with self.connect() as conn:
            cur = await conn.execute(
                "SELECT 1 FROM post_likes WHERE post_id = ? AND user_id = ?",
                (post_id, user_id),
            )
            exists = await cur.fetchone()
            if exists:
                await conn.execute(
                    "DELETE FROM post_likes WHERE post_id = ? AND user_id = ?",
                    (post_id, user_id),
                )
                liked = False
            else:
                await conn.execute(
                    "INSERT INTO post_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
                    (post_id, user_id, BaseEntity.utc_now_iso()),
                )
                liked = True

            cnt_cur = await conn.execute(
                "SELECT COUNT(*) AS cnt FROM post_likes WHERE post_id = ?",
                (post_id,),
            )
            cnt_row = await cnt_cur.fetchone()
            return liked, int(cnt_row["cnt"]) if cnt_row else 0

    async def set_post_pinned(self, post_id: int, is_pinned: bool, viewer_id: int) -> Post | None:
        async with self.connect() as conn:
            await conn.execute(
                "UPDATE posts SET is_pinned = ? WHERE id = ?",
                (1 if is_pinned else 0, post_id),
            )
            return await self._fetch_post_by_id(conn, post_id, viewer_id)

    async def delete_post(self, post_id: int) -> bool:
        async with self.connect() as conn:
            cur = await conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
            return cur.rowcount > 0

    async def create_comment(self, post_id: int, author_id: int, content: str) -> Comment:
        comment = Comment(post_id=post_id, author_id=author_id, content=content)
        async with self.connect() as conn:
            cur = await conn.execute(
                "INSERT INTO comments (post_id, author_id, content, created_at) VALUES (?, ?, ?, ?)",
                (comment.post_id, comment.author_id, comment.content, comment.created_at),
            )
            comment_id = cur.lastrowid
            row_cur = await conn.execute(
                """
                SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.id = c.author_id
                WHERE c.id = ?
                """,
                (comment_id,),
            )
            row = await row_cur.fetchone()
            return Comment.from_row(row)  # type: ignore[arg-type]

    async def list_comments(self, post_id: int) -> list[Comment]:
        async with self.connect() as conn:
            cur = await conn.execute(
                """
                SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.id = c.author_id
                WHERE c.post_id = ?
                ORDER BY c.id ASC
                """,
                (post_id,),
            )
            rows = await cur.fetchall()
            return [Comment.from_row(r) for r in rows]

    async def store_encrypted_message(
        self,
        sender_id: int,
        recipient_id: int,
        ciphertext_b64: str,
        nonce_b64: str,
        salt_b64: str,
        sender_public_key_b64: str,
        created_at: str | None = None,
    ) -> Message:
        msg = Message(
            sender_id=sender_id,
            recipient_id=recipient_id,
            ciphertext_b64=ciphertext_b64,
            nonce_b64=nonce_b64,
            salt_b64=salt_b64,
            sender_public_key_b64=sender_public_key_b64,
            created_at=created_at,
        )
        async with self.connect() as conn:
            cur = await conn.execute(
                """
                INSERT INTO messages (
                    sender_id, recipient_id, ciphertext_b64, nonce_b64, salt_b64,
                    sender_public_key_b64, is_read, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    msg.sender_id,
                    msg.recipient_id,
                    msg.ciphertext_b64,
                    msg.nonce_b64,
                    msg.salt_b64,
                    msg.sender_public_key_b64,
                    msg.created_at,
                ),
            )
            msg_id = cur.lastrowid
            row_cur = await conn.execute(
                """
                SELECT
                    m.*,
                    su.username AS sender_username,
                    ru.username AS recipient_username
                FROM messages m
                JOIN users su ON su.id = m.sender_id
                JOIN users ru ON ru.id = m.recipient_id
                WHERE m.id = ?
                """,
                (msg_id,),
            )
            row = await row_cur.fetchone()
            return Message.from_row(row)  # type: ignore[arg-type]

    async def list_conversation_messages(
        self,
        user_id: int,
        peer_id: int,
        limit: int = 50,
    ) -> list[Message]:
        bounded = max(1, min(limit, 200))
        async with self.connect() as conn:
            await conn.execute(
                "UPDATE messages SET is_read = 1 WHERE sender_id = ? AND recipient_id = ? AND is_read = 0",
                (peer_id, user_id),
            )
            cur = await conn.execute(
                """
                SELECT * FROM (
                    SELECT
                        m.*,
                        su.username AS sender_username,
                        ru.username AS recipient_username
                    FROM messages m
                    JOIN users su ON su.id = m.sender_id
                    JOIN users ru ON ru.id = m.recipient_id
                    WHERE (m.sender_id = ? AND m.recipient_id = ?)
                       OR (m.sender_id = ? AND m.recipient_id = ?)
                    ORDER BY m.id DESC
                    LIMIT ?
                ) sub
                ORDER BY sub.id ASC
                """,
                (user_id, peer_id, peer_id, user_id, bounded),
            )
            rows = await cur.fetchall()
            return [Message.from_row(r) for r in rows]

    async def get_unread_counts(self, user_id: int) -> dict[str, Any]:
        async with self.connect() as conn:
            cur = await conn.execute(
                """
                SELECT m.sender_id, u.username, u.display_name, COUNT(*) AS cnt
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.recipient_id = ? AND m.is_read = 0
                GROUP BY m.sender_id, u.username, u.display_name
                """,
                (user_id,),
            )
            rows = await cur.fetchall()
        by_sender = [
            {
                "sender_id": int(r["sender_id"]),
                "username": r["username"],
                "display_name": r["display_name"],
                "unread_count": int(r["cnt"]),
            }
            for r in rows
        ]
        return {
            "total_unread": sum(item["unread_count"] for item in by_sender),
            "by_sender": by_sender,
        }

    async def log_integration_event(
        self, source_name: str, event_type: str, post_id: int | None
    ) -> None:
        async with self.connect() as conn:
            await conn.execute(
                """
                INSERT INTO integration_logs (source_name, event_type, post_id, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (source_name[:80], event_type[:80], post_id, BaseEntity.utc_now_iso()),
            )

    async def list_integration_logs(self, limit: int = 20) -> list[dict[str, Any]]:
        async with self.connect() as conn:
            cur = await conn.execute(
                "SELECT * FROM integration_logs ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            )
            rows = await cur.fetchall()
            return [dict(r) for r in rows]
