"""Generators for lazy, memory-efficient feed and encrypted message loading."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterable, Iterator
from typing import Any, Awaitable, TypeVar

T = TypeVar("T")


def chunk_iterable(items: Iterable[T], chunk_size: int) -> Iterator[list[T]]:
    """Yield successive fixed-size lists from an iterable without materializing it upfront."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive.")
    batch: list[T] = []
    for item in items:
        batch.append(item)
        if len(batch) == chunk_size:
            yield batch
            batch = []
    if batch:
        yield batch


def feed_page_generator(
    fetch_page_fn: Callable[[int | None, int], dict[str, Any]],
    page_size: int = 10,
    start_cursor: int | None = None,
) -> Iterator[list[dict[str, Any]]]:
    """Lazily yield pages of feed posts using cursor-based pagination."""
    cursor = start_cursor
    while True:
        payload = fetch_page_fn(cursor, page_size)
        items = payload.get("items", [])
        if not items:
            break
        yield items
        next_cursor = payload.get("next_cursor")
        if next_cursor is None:
            break
        cursor = int(next_cursor)


def stream_feed_items(
    fetch_page_fn: Callable[[int | None, int], dict[str, Any]],
    page_size: int = 10,
    max_items: int | None = None,
) -> Iterator[dict[str, Any]]:
    """Yield individual feed items lazily across cursor-paginated batches."""
    emitted = 0
    for batch in feed_page_generator(fetch_page_fn, page_size=page_size):
        for item in batch:
            yield item
            emitted += 1
            if max_items is not None and emitted >= max_items:
                return


async def async_feed_generator(
    fetch_page_coro: Callable[[int | None, int], Awaitable[dict[str, Any]]],
    page_size: int = 10,
    start_cursor: int | None = None,
) -> AsyncIterator[list[dict[str, Any]]]:
    """Asynchronously yield feed post batches on demand."""
    cursor = start_cursor
    while True:
        payload = await fetch_page_coro(cursor, page_size)
        items = payload.get("items", [])
        if not items:
            break
        yield items
        next_cursor = payload.get("next_cursor")
        if next_cursor is None:
            break
        cursor = int(next_cursor)


def message_history_generator(
    encrypted_messages: Iterable[dict[str, Any]],
    decrypt_fn: Callable[[dict[str, Any]], str],
) -> Iterator[dict[str, Any]]:
    """Lazily decrypt encrypted message envelopes as the UI consumes them."""
    for envelope in encrypted_messages:
        item = dict(envelope)
        try:
            item["plaintext"] = decrypt_fn(envelope)
            item["decryption_ok"] = True
        except Exception:
            item["plaintext"] = "[Unable to decrypt with current session key]"
            item["decryption_ok"] = False
        yield item
