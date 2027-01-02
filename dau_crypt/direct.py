"""The digests of :mod:`dau_crypt.expressions`, called on a Series or a
sequence of byte buffers directly, with no frame or query.

:func:`digests` runs the same compiled code as the expression it names, on
the host, with no card and no other dau package, and gives the same bytes in
the same order. ``import dau_crypt`` works without the compiled library and
without polars. Calling :func:`digests` needs the library, and polars only for
a Series.
"""

from __future__ import annotations

import sys
from importlib import import_module
from typing import TYPE_CHECKING, overload

from dau_crypt.expressions import _key, _library

if TYPE_CHECKING:
    from collections.abc import Sequence

    import polars as pl

__all__ = ("digests",)


@overload
def digests(values: pl.Series, algorithm: str, key: bytes | bytearray | memoryview | None = None) -> pl.Series: ...


@overload
def digests(values: Sequence[bytes | bytearray | None], algorithm: str, key: bytes | bytearray | memoryview | None = None) -> list[bytes | None]: ...


def digests(values, algorithm, key=None):
    """The ``algorithm`` digest of each value, as the expression of that name
    computes it; ``key`` is the key of ``hmac_sha256`` and of no other, as
    ``bytes``, ``bytearray`` or ``memoryview``.

    A Series (Binary, Int64 or UInt64) gives a Binary Series with its name
    and nulls. A sequence of ``bytes`` or ``bytearray`` values gives a list of
    32-byte ``bytes``, with ``None`` for ``None``. One ``bytes``,
    ``bytearray`` or ``memoryview`` is not a batch and raises ``TypeError``.
    """
    if isinstance(values, (bytes, bytearray, memoryview)):
        raise TypeError(f"dau_crypt.digests takes a sequence of values, not one {type(values).__name__}: wrap it in a list")
    key = None if key is None else _key(key)
    _library()
    native = import_module("dau_crypt.dau_crypt")
    # a Series exists only once polars is imported, so a buffer call never imports it
    polars = sys.modules.get("polars")
    if polars is not None and isinstance(values, polars.Series):
        return native.digest_series(algorithm, values, key)
    return native.digest_buffers(algorithm, values, key)
