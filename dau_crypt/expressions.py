"""SHA-256, HMAC-SHA256, Keccak-256 and SHA3-256 of a column as polars
expressions.

Polars has no digest expressions, so :func:`sha256_expression`,
:func:`sha256_two_block_expression`, :func:`hmac_sha256_expression`,
:func:`keccak256_expression` and :func:`sha3_256_expression` hash on the
host through ``map_batches``, byte for byte what the ``sha256``,
``sha256-two-block``, ``hmac-sha256``, ``keccak256`` and ``sha3-256`` cores
compute. All but Keccak-256 use ``hashlib``. It has no Keccak-256, so
:func:`keccak256_expression` runs the permutation in Python, which is far
slower. A value is a row's ``8 * key_words`` bytes: a binary value of
exactly that length, or, with ``key_words`` 1, a 64-bit integer as its eight
little-endian bytes, the stream word the core reads. The result is a binary
column of the digest's leading ``8 * digest_words`` bytes. A null stays
null.

The function ``map_batches`` runs is a :class:`Sha256Digest`,
:class:`Sha256TwoBlockDigest`, :class:`HmacSha256Digest`, :class:`Keccak256Digest` or
:class:`Sha3_256Digest`, and it is kept in the query plan. It names the
core (``core``), the module parameters (``parameters``) and the config port
values (``config``) a design would place the core with, so a compiler that
finds one in a plan can put the hash on the card. An HMAC's key is part of
the expression, so it is in any serialized plan as well.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import ClassVar

import polars as pl

from dau_crypt.hmac_sha256 import hmac_sha256_midstates
from dau_crypt.keccak import keccak256_digest, sha3_256_digest
from dau_crypt.sha256 import sha256_digest

__all__ = (
    "HmacSha256Digest",
    "Keccak256Digest",
    "Sha3_256Digest",
    "Sha256Digest",
    "Sha256TwoBlockDigest",
    "hmac_sha256_expression",
    "keccak256_expression",
    "sha3_256_expression",
    "sha256_expression",
    "sha256_two_block_expression",
)

_UINT64 = (1 << 64) - 1


def _rows(series: pl.Series, key_words: int) -> Iterator[bytes | None]:
    """Each value as the bytes of one row, or None for a null."""
    if series.dtype in (pl.Int64, pl.UInt64):
        if key_words != 1:
            raise ValueError(f"a 64-bit integer is one word, not {key_words}")
        for value in series.to_list():
            yield None if value is None else (value & _UINT64).to_bytes(8, "little")
    elif series.dtype == pl.Binary:
        for value in series.to_list():
            if value is not None and len(value) != 8 * key_words:
                raise ValueError(f"a value is {len(value)} bytes, not {8 * key_words}")
            yield value
    else:
        raise TypeError(f"a {series.dtype} column is not a row of 64-bit words: hash a binary or 64-bit integer column")


@dataclass(frozen=True)
class _RowDigest:
    key_words: int
    digest_words: int = 4
    core: ClassVar[str]
    # the rows the core pads into its blocks
    min_key_words: ClassVar[int] = 1
    max_key_words: ClassVar[int] = 6

    def __post_init__(self) -> None:
        if not self.min_key_words <= self.key_words <= self.max_key_words:
            raise ValueError(f"key_words must be in [{self.min_key_words}, {self.max_key_words}] for {self.core}, got {self.key_words}")
        if not 1 <= self.digest_words <= 4:
            raise ValueError(f"digest_words must be in [1, 4], got {self.digest_words}")

    @property
    def parameters(self) -> dict[str, int]:
        """The core's module parameters."""
        return {"KEY_WORDS": self.key_words, "DIGEST_WORDS": self.digest_words}


@dataclass(frozen=True)
class Sha256Digest(_RowDigest):
    """The leading ``8 * digest_words`` bytes of each value's SHA-256, as the
    ``sha256`` core computes them."""

    core: ClassVar[str] = "sha256"

    @property
    def config(self) -> dict[str, str]:
        """The core's config port values: it has none."""
        return {}

    def __call__(self, series: pl.Series) -> pl.Series:
        digests = [None if row is None else sha256_digest(row, self.digest_words) for row in _rows(series, self.key_words)]
        return pl.Series(series.name, digests, dtype=pl.Binary)


@dataclass(frozen=True)
class Sha256TwoBlockDigest(Sha256Digest):
    """The leading ``8 * digest_words`` bytes of each value's SHA-256, for
    rows of 56 to 112 bytes, as the ``sha256-two-block`` core computes
    them."""

    core: ClassVar[str] = "sha256-two-block"
    min_key_words: ClassVar[int] = 7
    max_key_words: ClassVar[int] = 14


@dataclass(frozen=True)
class HmacSha256Digest(_RowDigest):
    """The leading ``8 * digest_words`` bytes of each value's HMAC-SHA256
    under ``key``, as the ``hmac-sha256`` core computes them."""

    key: bytes = field(repr=False, kw_only=True)
    core: ClassVar[str] = "hmac-sha256"

    @property
    def config(self) -> dict[str, str]:
        """The core's config port values: the key's two midstates, as the
        sized literals a design binds them to."""
        inner, outer = hmac_sha256_midstates(self.key)
        return {"cfg_inner": f"256'h{inner:064x}", "cfg_outer": f"256'h{outer:064x}"}

    def __call__(self, series: pl.Series) -> pl.Series:
        keyed = hmac.new(self.key, digestmod=hashlib.sha256)
        digests = []
        for row in _rows(series, self.key_words):
            if row is None:
                digests.append(None)
                continue
            mac = keyed.copy()
            mac.update(row)
            digests.append(mac.digest()[: 8 * self.digest_words])
        return pl.Series(series.name, digests, dtype=pl.Binary)


@dataclass(frozen=True)
class Keccak256Digest(_RowDigest):
    """The leading ``8 * digest_words`` bytes of each value's Keccak-256, as
    the ``keccak256`` core computes them."""

    core: ClassVar[str] = "keccak256"
    max_key_words: ClassVar[int] = 16

    @property
    def config(self) -> dict[str, str]:
        """The core's config port values: it has none."""
        return {}

    def __call__(self, series: pl.Series) -> pl.Series:
        digests = [None if row is None else keccak256_digest(row, self.digest_words) for row in _rows(series, self.key_words)]
        return pl.Series(series.name, digests, dtype=pl.Binary)


@dataclass(frozen=True)
class Sha3_256Digest(_RowDigest):
    """The leading ``8 * digest_words`` bytes of each value's SHA3-256, as the
    ``sha3-256`` core computes them."""

    core: ClassVar[str] = "sha3-256"
    max_key_words: ClassVar[int] = 16

    @property
    def config(self) -> dict[str, str]:
        """The core's config port values: it has none."""
        return {}

    def __call__(self, series: pl.Series) -> pl.Series:
        digests = [None if row is None else sha3_256_digest(row, self.digest_words) for row in _rows(series, self.key_words)]
        return pl.Series(series.name, digests, dtype=pl.Binary)


def sha256_expression(expr: pl.Expr, key_words: int, digest_words: int = 4) -> pl.Expr:
    """The leading ``8 * digest_words`` bytes of the SHA-256 of each value of
    ``expr``, a row of ``key_words`` 64-bit words."""
    return expr.map_batches(Sha256Digest(key_words, digest_words), return_dtype=pl.Binary)


def sha256_two_block_expression(expr: pl.Expr, key_words: int, digest_words: int = 4) -> pl.Expr:
    """The leading ``8 * digest_words`` bytes of the SHA-256 of each value of
    ``expr``, a row of ``key_words`` 64-bit words, 7 to 14 of them."""
    return expr.map_batches(Sha256TwoBlockDigest(key_words, digest_words), return_dtype=pl.Binary)


def hmac_sha256_expression(expr: pl.Expr, key: bytes, key_words: int, digest_words: int = 4) -> pl.Expr:
    """The leading ``8 * digest_words`` bytes of the HMAC-SHA256 under ``key``
    of each value of ``expr``, a row of ``key_words`` 64-bit words."""
    return expr.map_batches(HmacSha256Digest(key_words, digest_words, key=key), return_dtype=pl.Binary)


def keccak256_expression(expr: pl.Expr, key_words: int, digest_words: int = 4) -> pl.Expr:
    """The leading ``8 * digest_words`` bytes of the Keccak-256 of each value
    of ``expr``, a row of ``key_words`` 64-bit words."""
    return expr.map_batches(Keccak256Digest(key_words, digest_words), return_dtype=pl.Binary)


def sha3_256_expression(expr: pl.Expr, key_words: int, digest_words: int = 4) -> pl.Expr:
    """The leading ``8 * digest_words`` bytes of the SHA3-256 of each value of
    ``expr``, a row of ``key_words`` 64-bit words."""
    return expr.map_batches(Sha3_256Digest(key_words, digest_words), return_dtype=pl.Binary)
