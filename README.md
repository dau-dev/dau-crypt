# dau crypt

Cryptographic cores and software for dau: hashes, keyed hashes, checksums and ciphers over columns

[![Build Status](https://github.com/dau-dev/dau-crypt/actions/workflows/build.yaml/badge.svg?branch=main&event=push)](https://github.com/dau-dev/dau-crypt/actions/workflows/build.yaml)
[![codecov](https://codecov.io/gh/dau-dev/dau-crypt/branch/main/graph/badge.svg)](https://codecov.io/gh/dau-dev/dau-crypt)
[![License](https://img.shields.io/github/license/dau-dev/dau-crypt)](https://github.com/dau-dev/dau-crypt)
[![PyPI](https://img.shields.io/pypi/v/dau-crypt.svg)](https://pypi.python.org/pypi/dau-crypt)

## Overview

dau-crypt holds cryptographic cores for dau and the tiles that put them behind polars expressions: digests, keyed hashes, checksums and ciphers over columns. They are declared in `dau_crypt/config/dau-crypt/cores.yaml`. Select the group with `+dau-crypt=cores` to compose them next to dau-core's palette.

- `sha256` replaces a fixed-width key of up to 48 bytes in each row with the leading words of the key's SHA-256 digest. Its rounds are a 64-stage pipeline, and it takes a row every `max(KEY_WORDS, DIGEST_WORDS)` cycles. `dau_crypt.sha256` is its golden and the packing of keys and digests into stream words.

## Documentation

The full documentation is at
[dau-dev.github.io/dau-crypt](https://dau-dev.github.io/dau-crypt/).

- **How-to guides**: [Add a core](docs/src/how-to/add-a-core.md) ·
  [Develop and contribute](docs/src/how-to/develop.md).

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

> [!NOTE]
> This library was generated using [copier](https://copier.readthedocs.io/en/stable/) from the [Base Python Project Template repository](https://github.com/python-project-templates/base).
