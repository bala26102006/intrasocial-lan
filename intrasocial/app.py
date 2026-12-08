"""Streamlit interactive web interface for IntraSocial."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

# Ensure package root is importable when invoked via `streamlit run intrasocial/app.py`
ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import streamlit as st

from intrasocial.client import APIError, AsyncIntraSocialClient, run_async
from intrasocial.config import get_settings
from intrasocial.decorators import AuthenticationError, require_auth
from intrasocial.generators import feed_page_generator, message_history_generator
from intrasocial.models import BaseEntity, Post, Role, User
from intrasocial.security import (
    decrypt_direct_message,
    decrypt_private_key,
    encrypt_direct_message,
    key_fingerprint,
    sanitize_text,
)
from intrasocial.ui_styles import get_app_css

st.set_page_config(
    page_title="IntraSocial - Internal Network",
    layout="wide",
    initial_sidebar_state="collapsed",
)


def _get_api_url() -> str:
    return os.getenv("INTRASOCIAL_API_URL", get_settings().api_base_url)


def _init_session_state() -> None:
    defaults: dict[str, Any] = {
        "auth_token": None,
        "current_user_dict": None,
        "private_key_bytes": None,
        "active_section": "Feed",
        "feed_pages": [],
        "feed_next_cursor": None,
        "feed_filter_key": None,
        "selected_peer_id": None,
        "flash_message": None,
        "flash_level": "info",
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _set_flash(message: str, level: str = "success") -> None:
    st.session_state["flash_message"] = message
    st.session_state["flash_level"] = level


def _show_flash() -> None:
    msg = st.session_state.pop("flash_message", None)
    level = st.session_state.pop("flash_level", "info")
    if not msg:
        return
    if level == "error":
        st.error(msg)
    elif level == "warning":
        st.warning(msg)
    elif level == "success":
        st.success(msg)
    else:
        st.info(msg)


def _session_user_model() -> User | None:
    data = st.session_state.get("current_user_dict")
    if not data:
        return None
    return User(
        entity_id=data["id"],
        username=data["username"],
        display_name=data["display_name"],
        department=data.get("department", "General"),
        bio=data.get("bio", ""),
        role=Role(data.get("role", "member")),
        public_key_b64=data.get("public_key_b64", ""),
        encrypted_private_key_b64=data.get("encrypted_private_key_b64", ""),
        key_salt_b64=data.get("key_salt_b64", ""),
        key_nonce_b64=data.get("key_nonce_b64", ""),
        is_active=data.get("is_active", True),
        created_at=data.get("created_at"),
    )


def _logout() -> None:
    for key in (
        "auth_token",
        "current_user_dict",
        "private_key_bytes",
        "feed_pages",
        "feed_next_cursor",
        "feed_filter_key",
        "selected_peer_id",
    ):
        st.session_state[key] = [] if key == "feed_pages" else None
    for secret_widget_key in (
        "login_password",
        "reg_password",
        "dm_unlock_passphrase",
        "profile_unlock_passphrase",
    ):
        st.session_state.pop(secret_widget_key, None)
    st.session_state["active_section"] = "Feed"


def _unlock_session_key(user_dict: dict[str, Any], passphrase: str) -> bool:
    try:
        raw_priv = decrypt_private_key(
            user_dict["encrypted_private_key_b64"],
            user_dict["key_salt_b64"],
            user_dict["key_nonce_b64"],
            passphrase,
        )
        st.session_state["private_key_bytes"] = raw_priv
        return True
    except ValueError:
        return False


def _render_auth_view(client: AsyncIntraSocialClient) -> None:
    registered_users: int | None = None
    try:
        health = run_async(client.health())
        registered_users = int(health["registered_users"])
        lan_info = f"LAN Node: http://{health['lan_ip']}:{health['ui_port']} | Users: {registered_users}"
    except Exception:
        lan_info = "Backend API unavailable. Ensure the FastAPI server is running."

    st.markdown(
        f"""
        <div class="is-header">
            <div>
                <div class="is-brand">IntraSocial</div>
                <div class="is-subtitle">LAN-Based Internal Social Media and End-to-End Encrypted Messaging</div>
            </div>
            <div class="is-meta-row">
                <span class="is-badge is-badge-accent">{sanitize_text(lan_info)}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        if registered_users == 0:
            st.info(
                "No accounts are registered yet. Open the Create Account tab to register the first Admin account."
            )
        with st.form("login_form", clear_on_submit=False, enter_to_submit=True):
            username = st.text_input(
                "Username",
                key="login_username",
                placeholder="e.g. jsmith",
                autocomplete="username",
                required=True,
            )
            password = st.text_input(
                "Password",
                key="login_password",
                type="password",
                autocomplete="current-password",
                required=True,
            )
            submitted = st.form_submit_button("Sign In", type="primary", use_container_width=True)
        if submitted:
            cleaned_username = (username or "").strip()
            entered_password = password or ""
            if not cleaned_username or not entered_password:
                st.warning("Enter both your username and password to sign in.")
            else:
                try:
                    auth_data = run_async(client.login(cleaned_username, entered_password))
                    st.session_state["auth_token"] = auth_data["access_token"]
                    st.session_state["current_user_dict"] = auth_data["user"]
                    unlocked = _unlock_session_key(auth_data["user"], entered_password)
                    st.session_state["feed_filter_key"] = None
                    st.session_state.pop("login_password", None)
                    if unlocked:
                        _set_flash("Signed in and E2EE key unlocked for this session.", "success")
                    else:
                        _set_flash(
                            "Signed in. Unlock your E2EE key in Messages or Profile to read encrypted messages.",
                            "warning",
                        )
                    st.rerun()
                except APIError as exc:
                    st.error(exc.detail)
                except Exception as exc:
                    st.error(f"Connection error: {exc}")

    with tab_register:
        st.caption(
            "Your X25519 encryption key pair is generated in-session and your private key is encrypted "
            "with your password before leaving your session. The first registered account is assigned Admin."
        )
        with st.form("register_form", clear_on_submit=False, enter_to_submit=True):
            col1, col2 = st.columns(2)
            with col1:
                reg_username = st.text_input(
                    "Username (3-32 chars)",
                    key="reg_username",
                    placeholder="alex.chen",
                    autocomplete="username",
                    required=True,
                )
                reg_display = st.text_input(
                    "Display Name",
                    key="reg_display_name",
                    placeholder="Alex Chen",
                    required=True,
                )
            with col2:
                reg_dept = st.text_input("Department", key="reg_department", value="Engineering")
                reg_password = st.text_input(
                    "Password (min 8 chars)",
                    key="reg_password",
                    type="password",
                    autocomplete="new-password",
                    required=True,
                )
            reg_bio = st.text_area("Short Bio (optional)", key="reg_bio", max_chars=300, height=80)
            reg_submit = st.form_submit_button("Register Account", type="primary", use_container_width=True)

        if reg_submit:
            cleaned_reg_user = (reg_username or "").strip()
            cleaned_reg_name = (reg_display or "").strip()
            entered_reg_pw = reg_password or ""
            if not cleaned_reg_user or not cleaned_reg_name:
                st.warning("Username and Display Name are required.")
            elif len(entered_reg_pw) < 8:
                st.warning("Password must be at least 8 characters long.")
            else:
                try:
                    auth_data, raw_priv = run_async(
                        client.register(
                            username=cleaned_reg_user,
                            display_name=cleaned_reg_name,
                            password=entered_reg_pw,
                            department=(reg_dept or "").strip() or "General",
                            bio=(reg_bio or "").strip(),
                        )
                    )
                    st.session_state["auth_token"] = auth_data["access_token"]
                    st.session_state["current_user_dict"] = auth_data["user"]
                    st.session_state["private_key_bytes"] = raw_priv
                    st.session_state["feed_filter_key"] = None
                    st.session_state.pop("reg_password", None)
                    _set_flash("Account created with E2EE identity keys.", "success")
                    st.rerun()
                except (APIError, ValueError) as exc:
                    detail = exc.detail if isinstance(exc, APIError) else str(exc)
                    st.error(detail)
                except Exception as exc:
                    st.error(f"Connection error: {exc}")


@require_auth
def _render_feed_section(client: AsyncIntraSocialClient, current_user: User) -> None:
    st.subheader("Internal Feed")

    with st.expander("Create New Post", expanded=False):
        with st.form("create_post_form", clear_on_submit=True):
            c1, c2 = st.columns([3, 1])
            with c1:
                title = st.text_input("Title", max_chars=140, placeholder="Brief summary of your update")
            with c2:
                category = st.selectbox("Category", list(Post.VALID_CATEGORIES))
            content = st.text_area("Message", max_chars=4000, height=120, placeholder="Write your post...")
            pin_post = False
            if current_user.can_moderate():
                pin_post = st.checkbox("Pin this post to top announcements")
            post_btn = st.form_submit_button("Publish Post", type="primary", use_container_width=True)

        if post_btn:
            try:
                run_async(client.create_post(title=title, content=content, category=category, is_pinned=pin_post))
                st.session_state["feed_filter_key"] = None
                _set_flash("Post published.", "success")
                st.rerun()
            except APIError as exc:
                st.error(exc.detail)

    f_col1, f_col2, f_col3 = st.columns([2, 3, 1])
    with f_col1:
        selected_cat = st.selectbox("Filter Category", ["All", *Post.VALID_CATEGORIES], key="feed_cat")
    with f_col2:
        search_q = st.text_input("Search Posts", placeholder="Keyword or author name", key="feed_search")
    with f_col3:
        st.write("")
        if st.button("Refresh", use_container_width=True):
            st.session_state["feed_filter_key"] = None
            st.rerun()

    filter_key = f"{selected_cat}|{search_q}"
    if st.session_state.get("feed_filter_key") != filter_key:
        page_gen = feed_page_generator(
            lambda cursor, limit: run_async(
                client.fetch_posts_page(
                    cursor=cursor,
                    limit=limit,
                    category=selected_cat,
                    search=search_q,
                )
            ),
            page_size=6,
        )
        first_batch = next(page_gen, [])
        st.session_state["feed_pages"] = first_batch
        st.session_state["feed_next_cursor"] = first_batch[-1]["id"] if len(first_batch) == 6 else None
        st.session_state["feed_filter_key"] = filter_key

    posts: list[dict[str, Any]] = st.session_state.get("feed_pages", [])
    if not posts:
        st.info("No posts match the current filter. Publish the first update above.")
        return

    # Show pinned posts first visually while preserving cursor order
    ordered_posts = sorted(posts, key=lambda p: (not p.get("is_pinned", False), -int(p["id"])))

    for post in ordered_posts:
        pinned_cls = " is-card-pinned" if post.get("is_pinned") else ""
        badges = [f"<span class='is-badge is-badge-accent'>{sanitize_text(post['category'])}</span>"]
        if post.get("is_pinned"):
            badges.append("<span class='is-badge is-badge-ok'>Pinned</span>")
        if post.get("source", "web") != "web":
            badges.append(f"<span class='is-badge'>{sanitize_text(post['source'])}</span>")

        st.markdown(
            f"""
            <div class="is-card{pinned_cls}">
                <div class="is-meta-row" style="margin-bottom:0.45rem;">{''.join(badges)}</div>
                <div class="is-card-title">{sanitize_text(post['title'])}</div>
                <div class="is-card-meta">
                    By {sanitize_text(post['author_display_name'])} (@{sanitize_text(post['author_username'])})
                    &middot; {sanitize_text(post['created_at'])}
                </div>
                <div class="is-card-body">{sanitize_text(post['content'])}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        a1, a2, a3 = st.columns([2, 2, 2])
        with a1:
            like_label = f"Liked ({post['likes_count']})" if post.get("liked_by_me") else f"Like ({post['likes_count']})"
            if st.button(like_label, key=f"like_{post['id']}", use_container_width=True):
                res = run_async(client.toggle_like(post["id"]))
                post["liked_by_me"] = res["liked"]
                post["likes_count"] = res["likes_count"]
                st.rerun()
        with a2:
            if current_user.can_moderate():
                pin_label = "Unpin" if post.get("is_pinned") else "Pin"
                if st.button(pin_label, key=f"pin_{post['id']}", use_container_width=True):
                    run_async(client.toggle_pin(post["id"]))
                    st.session_state["feed_filter_key"] = None
                    st.rerun()
        with a3:
            if post["author_id"] == current_user.id or current_user.can_moderate():
                if st.button("Delete", key=f"del_{post['id']}", use_container_width=True):
                    run_async(client.delete_post(post["id"]))
                    st.session_state["feed_filter_key"] = None
                    _set_flash("Post deleted.", "info")
                    st.rerun()

        with st.expander(f"Comments ({post['comments_count']})", expanded=False):
            comments = run_async(client.fetch_comments(post["id"]))
            if not comments:
                st.caption("No comments yet.")
            for c in comments:
                st.markdown(
                    f"**{sanitize_text(c['author_display_name'])}** "
                    f"`@{sanitize_text(c['author_username'])}` "
                    f"<span style='color:#4e5d78;font-size:0.8rem;'>{sanitize_text(c['created_at'])}</span>  \n"
                    f"{sanitize_text(c['content'])}",
                    unsafe_allow_html=True,
                )
            with st.form(f"comment_form_{post['id']}", clear_on_submit=True):
                c_text = st.text_input("Add a comment", max_chars=1500, label_visibility="collapsed", placeholder="Write a comment...")
                c_btn = st.form_submit_button("Post Comment")
            if c_btn and c_text.strip():
                try:
                    run_async(client.add_comment(post["id"], c_text.strip()))
                    post["comments_count"] = int(post["comments_count"]) + 1
                    st.rerun()
                except APIError as exc:
                    st.error(exc.detail)

    if st.session_state.get("feed_next_cursor") is not None:
        if st.button("Load Older Posts", use_container_width=True):
            next_gen = feed_page_generator(
                lambda cursor, limit: run_async(
                    client.fetch_posts_page(
                        cursor=cursor,
                        limit=limit,
                        category=selected_cat,
                        search=search_q,
                    )
                ),
                page_size=6,
                start_cursor=st.session_state["feed_next_cursor"],
            )
            more = next(next_gen, [])
            if more:
                existing_ids = {p["id"] for p in posts}
                posts.extend([p for p in more if p["id"] not in existing_ids])
                st.session_state["feed_next_cursor"] = more[-1]["id"] if len(more) == 6 else None
            else:
                st.session_state["feed_next_cursor"] = None
            st.rerun()


@require_auth
def _render_messages_section(
    client: AsyncIntraSocialClient,
    current_user: User,
    users: list[dict[str, Any]],
    unread_summary: dict[str, Any],
) -> None:
    st.subheader("End-to-End Encrypted Direct Messages")
    st.caption(
        "Messages are encrypted in your session using X25519 key exchange and AES-256-GCM before reaching the server."
    )

    priv_bytes = st.session_state.get("private_key_bytes")
    if priv_bytes is None:
        st.warning("Your E2EE private key is currently locked in this browser session.")
        with st.form("unlock_e2ee_form", enter_to_submit=True):
            passphrase = st.text_input(
                "Enter your account password to unlock E2EE keys",
                key="dm_unlock_passphrase",
                type="password",
                autocomplete="current-password",
                required=True,
            )
            unlock_btn = st.form_submit_button("Unlock Private Key", type="primary")
        if unlock_btn:
            if not passphrase:
                st.warning("Please enter your password.")
            elif _unlock_session_key(st.session_state["current_user_dict"], passphrase):
                st.session_state.pop("dm_unlock_passphrase", None)
                _set_flash("E2EE private key unlocked.", "success")
                st.rerun()
            else:
                st.error("Incorrect password. Unable to decrypt private key.")
        return

    peers = [u for u in users if u["id"] != current_user.id]
    if not peers:
        st.info("No other active users are registered yet. Once teammates join on the LAN, you can message them here.")
        return

    unread_map = {item["sender_id"]: item["unread_count"] for item in unread_summary.get("by_sender", [])}
    peer_labels = {
        p["id"]: f"{p['display_name']} (@{p['username']} - {p['department']})"
        + (f" [{unread_map[p['id']]} unread]" if unread_map.get(p["id"], 0) > 0 else "")
        for p in peers
    }
    peer_ids = list(peer_labels.keys())
    default_idx = 0
    if st.session_state.get("selected_peer_id") in peer_ids:
        default_idx = peer_ids.index(st.session_state["selected_peer_id"])

    selected_peer_id = st.selectbox(
        "Conversation Recipient",
        options=peer_ids,
        index=default_idx,
        format_func=lambda pid: peer_labels[pid],
    )
    st.session_state["selected_peer_id"] = selected_peer_id

    ctx = run_async(client.fetch_conversation_context(selected_peer_id))
    peer_key = ctx["peer_key"]
    thread_items = ctx["thread"]["items"]

    st.markdown(
        f"""
        <div class="is-card" style="padding:0.75rem 1rem;">
            <strong>{sanitize_text(peer_key['display_name'])}</strong> (@{sanitize_text(peer_key['username'])})
            &nbsp;|&nbsp;
            <span class="is-badge is-badge-ok">X25519 Fingerprint: {sanitize_text(peer_key['fingerprint'])}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.button("Refresh Conversation"):
        st.rerun()

    if not thread_items:
        st.info("No messages yet. Send the first encrypted message below.")
    else:
        decrypted_stream = message_history_generator(
            thread_items,
            lambda env: decrypt_direct_message(
                my_private_bytes=priv_bytes,
                peer_public_key_b64=peer_key["public_key_b64"],
                ciphertext_b64=env["ciphertext_b64"],
                nonce_b64=env["nonce_b64"],
                salt_b64=env["salt_b64"],
                sender_id=env["sender_id"],
                recipient_id=env["recipient_id"],
                timestamp_iso=env["created_at"],
            ),
        )
        for msg in decrypted_stream:
            is_outgoing = msg["sender_id"] == current_user.id
            row_cls = "is-msg-out" if is_outgoing else "is-msg-in"
            status_tag = "E2EE Verified" if msg["decryption_ok"] else "Key Mismatch"
            st.markdown(
                f"""
                <div class="is-msg-row {row_cls}">
                    <div class="is-msg-bubble">{sanitize_text(msg['plaintext'])}</div>
                    <div class="is-msg-meta">{sanitize_text(msg['created_at'])} &middot; {status_tag}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with st.form("send_dm_form", clear_on_submit=True):
        dm_text = st.text_area(
            "Encrypted Message",
            max_chars=4000,
            height=90,
            placeholder="Type a message (encrypted before transmission)...",
        )
        send_btn = st.form_submit_button("Encrypt and Send", type="primary", use_container_width=True)

    if send_btn:
        if not dm_text.strip():
            st.warning("Enter a message before sending.")
        else:
            ts = BaseEntity.utc_now_iso()
            envelope = encrypt_direct_message(
                sender_private_bytes=priv_bytes,
                recipient_public_key_b64=peer_key["public_key_b64"],
                plaintext=dm_text.strip(),
                sender_id=int(current_user.id),  # type: ignore[arg-type]
                recipient_id=int(selected_peer_id),
                timestamp_iso=ts,
            )
            envelope["recipient_id"] = int(selected_peer_id)
            envelope["created_at"] = ts
            run_async(client.send_encrypted_message(envelope))
            st.rerun()


@require_auth
def _render_directory_section(current_user: User, users: list[dict[str, Any]]) -> None:
    st.subheader("Team Directory")
    q = st.text_input("Filter Directory", placeholder="Search by name, username, or department")
    filtered = [
        u
        for u in users
        if not q.strip()
        or q.strip().lower() in u["display_name"].lower()
        or q.strip().lower() in u["username"].lower()
        or q.strip().lower() in u["department"].lower()
    ]
    if not filtered:
        st.info("No matching directory entries.")
        return

    for u in filtered:
        col1, col2 = st.columns([4, 1])
        with col1:
            st.markdown(
                f"""
                <div class="is-card">
                    <div class="is-card-title">{sanitize_text(u['display_name'])}
                        <span class="is-badge is-badge-accent">{sanitize_text(u['role'].upper())}</span>
                        <span class="is-badge">{sanitize_text(u['department'])}</span>
                    </div>
                    <div class="is-card-meta">
                        @{sanitize_text(u['username'])} &middot; Key Fingerprint: {sanitize_text(u.get('key_fingerprint', ''))}
                    </div>
                    <div class="is-card-body">{sanitize_text(u.get('bio') or 'No bio provided.')}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with col2:
            if u["id"] != current_user.id:
                st.write("")
                if st.button("Message", key=f"dir_msg_{u['id']}", use_container_width=True):
                    st.session_state["selected_peer_id"] = u["id"]
                    st.session_state["active_section"] = "Messages"
                    st.rerun()


@require_auth
def _render_profile_section(client: AsyncIntraSocialClient, current_user: User) -> None:
    st.subheader("Profile and Encryption Keys")

    with st.form("profile_update_form"):
        d_name = st.text_input("Display Name", value=current_user.display_name, max_chars=80)
        dept = st.text_input("Department", value=current_user.department, max_chars=60)
        bio = st.text_area("Bio", value=current_user.bio, max_chars=300, height=90)
        save_btn = st.form_submit_button("Save Profile", type="primary")
    if save_btn:
        try:
            updated = run_async(client.update_profile(d_name, dept, bio))
            st.session_state["current_user_dict"] = updated
            _set_flash("Profile updated.", "success")
            st.rerun()
        except APIError as exc:
            st.error(exc.detail)

    st.markdown("#### End-to-End Encryption Identity")
    fp = key_fingerprint(current_user.public_key_b64)
    st.code(f"Public Key (X25519 Base64): {current_user.public_key_b64}\nFingerprint: {fp}", language="text")

    if st.session_state.get("private_key_bytes") is not None:
        if st.button("Lock Private Key in This Session"):
            st.session_state["private_key_bytes"] = None
            _set_flash("Private key cleared from active session memory.", "info")
            st.rerun()
    else:
        with st.form("profile_unlock_form", enter_to_submit=True):
            pw = st.text_input(
                "Password to Unlock Private Key",
                key="profile_unlock_passphrase",
                type="password",
                autocomplete="current-password",
                required=True,
            )
            if st.form_submit_button("Unlock Key"):
                if not pw:
                    st.warning("Please enter your password.")
                elif _unlock_session_key(st.session_state["current_user_dict"], pw):
                    st.session_state.pop("profile_unlock_passphrase", None)
                    _set_flash("Private key unlocked.", "success")
                    st.rerun()
                else:
                    st.error("Invalid password.")


@require_auth
def _render_admin_section(client: AsyncIntraSocialClient, current_user: User, health: dict[str, Any]) -> None:
    if not current_user.can_admin():
        st.error("Administrator role required.")
        return

    st.subheader("Administration and External LAN Integrations")
    all_users = run_async(client.list_all_users(include_inactive=True))

    st.markdown("#### User Role and Access Control")
    for u in all_users:
        c1, c2, c3, c4 = st.columns([3, 2, 2, 2])
        with c1:
            status_txt = "Active" if u["is_active"] else "Inactive"
            st.write(f"**{u['display_name']}** (@{u['username']}) - {status_txt}")
        with c2:
            new_role = st.selectbox(
                "Role",
                options=[r.value for r in Role],
                index=[r.value for r in Role].index(u["role"]),
                key=f"role_sel_{u['id']}",
                label_visibility="collapsed",
                disabled=(u["id"] == current_user.id),
            )
        with c3:
            if u["id"] != current_user.id and new_role != u["role"]:
                if st.button("Apply Role", key=f"apply_role_{u['id']}"):
                    try:
                        run_async(client.update_user_role(u["id"], new_role))
                        _set_flash(f"Updated role for @{u['username']} to {new_role}.", "success")
                        st.rerun()
                    except APIError as exc:
                        st.error(exc.detail)
        with c4:
            if u["id"] != current_user.id:
                toggle_label = "Deactivate" if u["is_active"] else "Activate"
                if st.button(toggle_label, key=f"toggle_active_{u['id']}"):
                    try:
                        run_async(client.update_user_status(u["id"], not u["is_active"]))
                        _set_flash(f"Updated status for @{u['username']}.", "info")
                        st.rerun()
                    except APIError as exc:
                        st.error(exc.detail)

    st.divider()
    st.markdown("#### External REST Integration Webhook")
    integ = run_async(client.get_admin_integrations())
    lan_api = f"http://{health['lan_ip']}:{health['api_port']}"
    st.code(
        f"Integration API Key: {integ['integration_api_key']}\n"
        f"Announce Endpoint : POST {lan_api}{integ['webhook_endpoint']}\n"
        f"Summary Endpoint  : GET  {lan_api}{integ['summary_endpoint']}",
        language="text",
    )
    st.caption("Example PowerShell webhook call from another LAN machine:")
    st.code(
        f'Invoke-RestMethod -Method Post -Uri "{lan_api}/api/v1/integrations/announce" '
        f'-Headers @{{"X-Integration-Key"="{integ["integration_api_key"]}"}} '
        f'-ContentType "application/json" '
        f'-Body \'{{"source_name":"CI-Server","title":"Build Deployed","content":"Release v1.0 is live on LAN.","category":"Engineering","pin":false}}\'',
        language="powershell",
    )

    if integ["logs"]:
        st.markdown("#### Recent Integration Events")
        st.dataframe(integ["logs"], use_container_width=True, hide_index=True)


def main() -> None:
    _init_session_state()
    st.markdown(get_app_css(), unsafe_allow_html=True)

    api_url = _get_api_url()
    token = st.session_state.get("auth_token")
    client = AsyncIntraSocialClient(base_url=api_url, token=token)

    _show_flash()

    if not token or not st.session_state.get("current_user_dict"):
        _render_auth_view(client)
        return

    try:
        snapshot = run_async(client.fetch_workspace_snapshot())
    except APIError as exc:
        if exc.status_code == 401:
            _logout()
            st.warning("Your session has expired. Please sign in again.")
            st.rerun()
            return
        st.error(f"API error: {exc.detail}")
        return
    except Exception as exc:
        st.error(f"Unable to reach IntraSocial API ({api_url}): {exc}")
        return

    st.session_state["current_user_dict"] = snapshot["me"]
    current_user = _session_user_model()
    if current_user is None:
        _logout()
        st.rerun()
        return

    health = snapshot["health"]
    users = snapshot["users"]
    unread = snapshot["unread"]
    total_unread = int(unread.get("total_unread", 0))
    e2ee_badge = (
        "<span class='is-badge is-badge-ok'>E2EE Unlocked</span>"
        if st.session_state.get("private_key_bytes") is not None
        else "<span class='is-badge is-badge-warn'>E2EE Locked</span>"
    )
    unread_badge = (
        f"<span class='is-badge is-badge-accent'>Unread DMs: {total_unread}</span>"
        if total_unread > 0
        else "<span class='is-badge'>No Unread DMs</span>"
    )
    lan_url = f"http://{health['lan_ip']}:{health['ui_port']}"

    st.markdown(
        f"""
        <div class="is-header">
            <div>
                <div class="is-brand">IntraSocial</div>
                <div class="is-subtitle">
                    Signed in as {sanitize_text(current_user.display_name)} (@{sanitize_text(current_user.username)})
                    &middot; LAN URL: {sanitize_text(lan_url)}
                </div>
            </div>
            <div class="is-meta-row">
                <span class="is-badge is-badge-accent">{sanitize_text(current_user.role.value.upper())}</span>
                {e2ee_badge}
                {unread_badge}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    sections = ["Feed", "Messages", "Directory", "Profile"]
    if current_user.can_admin():
        sections.append("Admin")

    nav_cols = st.columns(len(sections) + 1)
    for idx, name in enumerate(sections):
        with nav_cols[idx]:
            label = f"{name} ({total_unread})" if name == "Messages" and total_unread > 0 else name
            btn_type = "primary" if st.session_state["active_section"] == name else "secondary"
            if st.button(label, key=f"nav_{name}", type=btn_type, use_container_width=True):
                st.session_state["active_section"] = name
                st.rerun()
    with nav_cols[-1]:
        if st.button("Sign Out", key="nav_logout", use_container_width=True):
            _logout()
            st.rerun()

    st.divider()
    active = st.session_state.get("active_section", "Feed")
    try:
        if active == "Feed":
            _render_feed_section(client, current_user=current_user)
        elif active == "Messages":
            _render_messages_section(client, current_user=current_user, users=users, unread_summary=unread)
        elif active == "Directory":
            _render_directory_section(current_user=current_user, users=users)
        elif active == "Profile":
            _render_profile_section(client, current_user=current_user)
        elif active == "Admin":
            _render_admin_section(client, current_user=current_user, health=health)
    except AuthenticationError as exc:
        st.error(str(exc))


if __name__ == "__main__":
    main()
