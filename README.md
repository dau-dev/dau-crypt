# dau crypt

Cryptographic cores and software for dau: hashes, keyed hashes, checksums and ciphers over columns

[![Build Status](https://github.com/dau-dev/dau-crypt/actions/workflows/build.yaml/badge.svg?branch=main&event=push)](https://github.com/dau-dev/dau-crypt/actions/workflows/build.yaml)
[![codecov](https://codecov.io/gh/dau-dev/dau-crypt/branch/main/graph/badge.svg)](https://codecov.io/gh/dau-dev/dau-crypt)
[![License](https://img.shields.io/github/license/dau-dev/dau-crypt)](https://github.com/dau-dev/dau-crypt)
[![PyPI](https://img.shields.io/pypi/v/dau-crypt.svg)](https://pypi.python.org/pypi/dau-crypt)

## Overview

dau-crypt holds cryptographic cores for dau and the tiles that put them behind polars expressions: digests, keyed hashes, checksums and ciphers over columns. They are declared in `dau_crypt/config/dau-crypt/cores.yaml`. Select the group with `+dau-crypt=cores` to compose them next to dau-core's palette. The group has no cores yet.

> [!NOTE]
> This library was generated using [copier](https://copier.readthedocs.io/en/stable/) from the [Base Python Project Template repository](https://github.com/python-project-templates/base).
