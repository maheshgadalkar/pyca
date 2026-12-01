#!/usr/bin/env python3
# s24_async_concurrency — bulk file-integrity pipeline. Crypto inside asyncio coroutines, thread and
# process pools, executors, callbacks, generators and a threading.local digest cache. The algorithm
# names reach hashlib / cryptography inside the worker functions: [USED]. A scheduled job that is
# defined but never scheduled holds a [DEAD] call.
"""Concurrent hashing, signing and encryption workers."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import threading
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from typing import AsyncIterator, Callable, Iterable, List

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # [USED]

DIGEST = "sha256"  # [USED] default worker digest
FAST_DIGEST = "blake2b"  # [USED] used by the process-pool path
SPARE_DIGEST = "sha3_512"  # [UNUSED] reserved for a future tier
KEY = os.urandom(32)

_local = threading.local()


def _cached_hasher():
    # one hash object per thread, recreated for each file
    if not hasattr(_local, "factory"):
        _local.factory = hashlib.sha256  # [USED] thread-local digest factory
    return _local.factory()


def digest_file(path: str) -> str:
    h = _cached_hasher()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def digest_bytes(data: bytes, name: str = DIGEST) -> str:
    return hashlib.new(name, data).hexdigest()  # [USED] name defaults to sha256, caller may pass another


def blake_digest(data: bytes) -> str:
    return hashlib.new(FAST_DIGEST, data).hexdigest()  # [USED] BLAKE2b in the process pool


def sign_chunk(data: bytes) -> bytes:
    return hmac.new(KEY, data, hashlib.sha256).digest()  # [USED] HMAC-SHA256


def seal_chunk(data: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(KEY).encrypt(nonce, data, None)  # [USED] AES-256-GCM


# ---- thread pool -----------------------------------------------------------------------------
def hash_many(paths: Iterable[str], workers: int = 8) -> List[str]:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(digest_file, p) for p in paths]
        return [f.result() for f in as_completed(futures)]


def hash_with_callback(path: str, done: Callable[[str], None]) -> None:
    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(digest_file, path).add_done_callback(lambda f: done(f.result()))


# ---- process pool ----------------------------------------------------------------------------
def blake_many(blobs: List[bytes]) -> List[str]:
    with ProcessPoolExecutor() as pool:
        return list(pool.map(blake_digest, blobs))


# ---- asyncio ---------------------------------------------------------------------------------
async def hash_async(data: bytes) -> str:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, digest_bytes, data)  # [USED] SHA-256 via executor


async def sign_all(chunks: List[bytes]) -> List[bytes]:
    return await asyncio.gather(*(asyncio.to_thread(sign_chunk, c) for c in chunks))  # [USED] HMAC-SHA256 per chunk


async def seal_stream(source: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    async for chunk in source:
        yield await asyncio.to_thread(seal_chunk, chunk)  # [USED] AES-GCM per chunk


async def producer(queue: "asyncio.Queue[bytes]", blobs: Iterable[bytes]) -> None:
    for b in blobs:
        await queue.put(b)
    await queue.put(b"")


async def consumer(queue: "asyncio.Queue[bytes]", results: List[str]) -> None:
    while True:
        item = await queue.get()
        if not item:
            break
        results.append(hashlib.sha512(item).hexdigest())  # [USED] SHA-512 in the consumer coroutine


async def pipeline(blobs: List[bytes]) -> List[str]:
    q: "asyncio.Queue[bytes]" = asyncio.Queue(maxsize=16)
    out: List[str] = []
    await asyncio.gather(producer(q, blobs), consumer(q, out))
    return out


# ---- generator and event handler --------------------------------------------------------------
def rolling_digests(chunks: Iterable[bytes]):
    h = hashlib.sha1()  # [USED] SHA-1 running digest for a legacy manifest format
    for c in chunks:
        h.update(c)
        yield h.copy().hexdigest()


class UploadHandler:
    """Event-style handler: on_complete is called by the upload framework."""

    def on_complete(self, body: bytes) -> str:
        return hashlib.md5(body).hexdigest()  # [USED] S3 ETag compatibility (MD5)


# ---- scheduled job that is never scheduled -------------------------------------------------------
def nightly_audit_job() -> str:  # never registered with the scheduler
    return hashlib.sha1(b"nightly").hexdigest()  # [DEAD] job is defined but nothing schedules it


if __name__ == "__main__":
    print(asyncio.run(pipeline([b"a", b"b", b"c"])))
