"""Custom decorators for authentication, RBAC access control, rate limiting, and auditing."""

from __future__ import annotations

import functools
import inspect
import logging
import time
from collections import defaultdict, deque
from typing import Any, Callable, Iterable

from intrasocial.models import Role, User

logger = logging.getLogger("intrasocial.security")


class AuthenticationError(Exception):
    """Raised when a caller is not authenticated."""


class AuthorizationError(Exception):
    """Raised when an authenticated caller lacks required permissions."""


class RateLimitError(Exception):
    """Raised when a caller exceeds an endpoint or action rate limit."""


def _extract_user(args: tuple[Any, ...], kwargs: dict[str, Any]) -> User | None:
    user = kwargs.get("current_user")
    if isinstance(user, User):
        return user
    for arg in args:
        if isinstance(arg, User):
            return arg
    return None


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Ensure an active authenticated User object is supplied to the wrapped function."""

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_user(args, kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required for this operation.")
            return await func(*args, **kwargs)

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        user = _extract_user(args, kwargs)
        if user is None or not user.is_active:
            raise AuthenticationError("Authentication required for this operation.")
        return func(*args, **kwargs)

    return sync_wrapper


def require_role(*allowed_roles: Role | str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Enforce role-based access control on authenticated handlers."""
    normalized: set[Role] = {r if isinstance(r, Role) else Role(r) for r in allowed_roles}

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_user(args, kwargs)
                if user is None or not user.is_active:
                    raise AuthenticationError("Authentication required.")
                if user.role not in normalized and not any(
                    user.role.has_at_least(req) for req in normalized
                ):
                    raise AuthorizationError(
                        f"Role '{user.role.value}' is not authorized for this action."
                    )
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_user(args, kwargs)
            if user is None or not user.is_active:
                raise AuthenticationError("Authentication required.")
            if user.role not in normalized and not any(
                user.role.has_at_least(req) for req in normalized
            ):
                raise AuthorizationError(
                    f"Role '{user.role.value}' is not authorized for this action."
                )
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def rate_limit(
    max_calls: int,
    window_seconds: int,
    key_func: Callable[..., str] | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """In-memory sliding-window rate limiter decorator."""
    buckets: dict[str, deque[float]] = defaultdict(deque)

    def _resolve_key(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
        if key_func is not None:
            return key_func(*args, **kwargs)
        user = _extract_user(args, kwargs)
        if user is not None:
            return f"user:{user.id or user.username}"
        request = kwargs.get("request")
        if request is not None and getattr(request, "client", None):
            return f"ip:{request.client.host}"
        return "global"

    def _check_bucket(key: str) -> None:
        now = time.monotonic()
        q = buckets[key]
        while q and (now - q[0]) > window_seconds:
            q.popleft()
        if len(q) >= max_calls:
            raise RateLimitError(
                f"Rate limit exceeded ({max_calls} calls per {window_seconds}s). Try again shortly."
            )
        q.append(now)

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                _check_bucket(_resolve_key(args, kwargs))
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            _check_bucket(_resolve_key(args, kwargs))
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def audit_action(action_name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Log security-relevant actions without exposing credentials or message plaintext."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_user(args, kwargs)
                actor = user.username if user else "anonymous"
                logger.info("action=%s actor=%s status=started", action_name, actor)
                try:
                    result = await func(*args, **kwargs)
                    logger.info("action=%s actor=%s status=success", action_name, actor)
                    return result
                except Exception as exc:
                    logger.warning(
                        "action=%s actor=%s status=failed error=%s",
                        action_name,
                        actor,
                        type(exc).__name__,
                    )
                    raise

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_user(args, kwargs)
            actor = user.username if user else "anonymous"
            logger.info("action=%s actor=%s status=started", action_name, actor)
            try:
                result = func(*args, **kwargs)
                logger.info("action=%s actor=%s status=success", action_name, actor)
                return result
            except Exception as exc:
                logger.warning(
                    "action=%s actor=%s status=failed error=%s",
                    action_name,
                    actor,
                    type(exc).__name__,
                )
                raise

        return sync_wrapper

    return decorator


def check_roles_summary(roles: Iterable[Role]) -> list[str]:
    """Return sorted string names of roles."""
    return sorted(r.value for r in roles)
