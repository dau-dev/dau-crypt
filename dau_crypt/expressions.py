"""SHA-256, HMAC-SHA256, Keccak-256 and SHA3-256 of a column, as native
polars expressions.

Each function returns an expression polars runs through the compiled library
built from ``rust/`` (an expression plugin), on the host, with no card and no
other dau package. In a query plan the expression is a plugin node that
names its function (``symbol``) and its keyword arguments (``kwargs``), so a
compiler that reads the plan can find it. For :func:`hmac_sha256` the key is
one of those arguments, so it is in any serialized plan.

A Binary value of any length is hashed as its bytes, and an Int64 or UInt64
value as its eight little-endian bytes, the stream word the cores read. Any
other dtype is an error. The result is a Binary column of the full 32-byte
digest, and a null stays null.

``import dau_crypt`` works without the compiled library and without polars.
Only calling one of these functions needs them.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import polars as pl

__all__ = ("hmac_sha256", "keccak256", "sha3_256", "sha256")

_PACKAGE = Path(__file__).parent


def _library() -> Path:
    """The compiled library, built into the package directory."""
    for path in sorted(_PACKAGE.iterdir()):
        if path.suffix in (".so", ".pyd", ".dll"):
            return path
    raise ImportError(f"the dau_crypt native library is not built: no compiled library in {_PACKAGE}")


def _key(key: object) -> bytes:
    """An HMAC key as bytes, from a ``bytes``, ``bytearray`` or ``memoryview``.
    Anything else is refused: ``bytes(3)`` would make a key of three zero
    bytes. :func:`hmac_sha256` does not use it yet, because dau-core and
    dau-polars build its tile shape with an integer in place of the key."""
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise TypeError(f"dau_crypt.hmac_sha256 takes a key of bytes, bytearray or memoryview, not {type(key).__name__}")
    return bytes(key)


def _digest(function: str, expr: pl.Expr | str, **kwargs: bytes) -> pl.Expr:
    from polars.plugins import register_plugin_function

    return register_plugin_function(plugin_path=_library(), function_name=function, args=expr, kwargs=kwargs or None, is_elementwise=True)


def sha256(expr: pl.Expr | str) -> pl.Expr:
    """The SHA-256 digest of each value of ``expr``."""
    return _digest("sha256", expr)


def hmac_sha256(expr: pl.Expr | str, key: bytes) -> pl.Expr:
    """The HMAC-SHA256 (RFC 2104) under ``key`` of each value of ``expr``."""
    return _digest("hmac_sha256", expr, key=bytes(key))


def keccak256(expr: pl.Expr | str) -> pl.Expr:
    """The Keccak-256 digest of each value of ``expr``, with the original
    Keccak padding that Ethereum uses."""
    return _digest("keccak256", expr)


def sha3_256(expr: pl.Expr | str) -> pl.Expr:
    """The SHA3-256 (FIPS 202) digest of each value of ``expr``."""
    return _digest("sha3_256", expr)
