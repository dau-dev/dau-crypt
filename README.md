# dau crypt

Cryptographic cores and software for dau: hashes and keyed hashes over columns

[![Build Status](https://github.com/dau-dev/dau-crypt/actions/workflows/build.yaml/badge.svg?branch=main&event=push)](https://github.com/dau-dev/dau-crypt/actions/workflows/build.yaml)
[![codecov](https://codecov.io/gh/dau-dev/dau-crypt/branch/main/graph/badge.svg)](https://codecov.io/gh/dau-dev/dau-crypt)
[![License](https://img.shields.io/github/license/dau-dev/dau-crypt)](https://github.com/dau-dev/dau-crypt)
[![PyPI](https://img.shields.io/pypi/v/dau-crypt.svg)](https://pypi.python.org/pypi/dau-crypt)

## Overview

dau-crypt holds cryptographic cores for dau and the tiles that put them behind polars expressions: digests and keyed hashes over columns, and threshold similarity of bit vectors for record linkage. They are declared in `dau_crypt/config/dau-crypt/cores.yaml`. Select the group with `+dau-crypt=cores` to compose them next to dau-core's palette.

- `sha256` replaces a fixed-width key of up to 48 bytes in each row with the leading words of the key's SHA-256 digest. Its rounds are a 64-stage pipeline, and it takes a row every `max(KEY_WORDS, DIGEST_WORDS)` cycles. `dau_crypt.golden.sha256` is its golden and the packing of keys and digests into stream words.
- `sha256-two-block` replaces a fixed-width key of 56 to 112 bytes in each row with the leading words of the key's SHA-256 digest. A row costs two compressions, both in one 64-stage pipeline that a row goes through twice, and the core takes a row every `max(KEY_WORDS, DIGEST_WORDS)` cycles.
- `hmac-sha256` replaces a fixed-width message of up to 48 bytes in each row with the leading words of its HMAC-SHA256 under a key fixed for the job. The host computes the key's two SHA-256 midstates once with `dau_crypt.golden.hmac_sha256.hmac_sha256_midstates` and sets them on the core's `cfg_inner` and `cfg_outer` config ports. A row costs two compressions, one from each midstate, in two 64-stage pipelines, and the core takes a row every `max(KEY_WORDS, DIGEST_WORDS)` cycles. The midstates are held in configuration registers for the life of a job and cleared after it; a design binds zeros there, so the key is in no bitstream.
- `keccak256` and `sha3-256` replace a fixed-width key of up to 128 bytes in each row with the leading words of its Keccak-256 (the Ethereum padding) or SHA3-256 digest. A row costs one Keccak-f[1600] permutation. The 24 rounds run in a ring of 8 round units that a row goes round 3 times, and the cores take a row every `max(KEY_WORDS, DIGEST_WORDS, 3)` cycles. `dau_crypt.golden.keccak` holds their goldens.
- `popcount-similarity` compares 1,024-bit bit vectors, such as the Bloom filters of record linkage or molecular fingerprints, with a tile of up to `ROWS` library vectors that a LOAD batch writes into on-chip memory. A query and a tile row pass when `ACOEF * popcount(q & l) >= P * (popcount(q) + popcount(l))`, which is Dice or Tanimoto at a threshold of `P/D`, and each passing pair leaves as one 64-bit record of the query index and the tile row. Each cycle compares one tile row with `K` queries, and the next `K` queries arrive while the current ones are compared, so `K` queries cost `max(16 * K, K + count + 4)` cycles. `dau_crypt.golden.popcount_similarity` is its golden and builds its LOAD image.
- The `sha256-digest` tile puts the `sha256` core behind `dau_crypt.sha256` over a column of 64-bit integers or of Binary values of one length, a multiple of 8 bytes up to 48: the column's value is the core's whole input record and the digest is the record it returns, so a query compiler maps the column to its digests with no field select.
- The `hmac-sha256-digest` tile puts the `hmac-sha256` core behind `dau_crypt.hmac_sha256` over the same columns. The key is an argument of the expression: the tile names the function that turns it into the core's two midstates, which the host sets for the job, so one built design serves any key.
- `dau_crypt.sha256`, `dau_crypt.hmac_sha256`, `dau_crypt.keccak256` and `dau_crypt.sha3_256` compute the same digests on the host, as native polars expressions over a Binary column of any length or a 64-bit integer column. Each returns the full 32-byte digest. Polars has no digest expressions of its own.
- `dau_crypt.dice_matches(expr, library, threshold)` is the comparison step of privacy-preserving record linkage, on the host. For each 128-byte Bloom filter of a Binary column, it returns the ascending row indices of the filters in `library` whose Dice coefficient with it is at least `threshold`, as a `List(UInt32)` column. It compares with integers only, so it gives the same answer as its golden, `dau_crypt.golden.similarity`. It runs on all cores.

## Documentation

The full documentation is at
[dau-dev.github.io/dau-crypt](https://dau-dev.github.io/dau-crypt/).

- **How-to guides**: [Add a core](docs/src/how-to/add-a-core.md) ·
  [Develop and contribute](docs/src/how-to/develop.md).
- **Reference**: [Cores and host expressions](docs/src/reference/cores.md):
  the cores and the tile the group declares, with their parameters and config
  ports, the polars expressions that compute the same bytes on the host, and
  Dice matching of Bloom filters.

## Installation

Requires Python 3.12 or newer.

```bash
pip install dau-crypt
```

For development:

```bash
git clone https://github.com/dau-dev/dau-crypt.git
cd dau-crypt
pip install -e ".[develop]"
```

Building from source compiles the polars expressions, so it needs a Rust toolchain.

> [!NOTE]
> This library was generated using [copier](https://copier.readthedocs.io/en/stable/) from the [Base Python Project Template repository](https://github.com/python-project-templates/base).
