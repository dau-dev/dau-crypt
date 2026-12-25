# Cores and host expressions

The cores in the `dau-crypt` group, declared in
`dau_crypt/config/dau-crypt/cores.yaml`. Select the group with
`+dau-crypt=cores`.

All five cores are row stages with the same row contract. A row in is
`KEY_WORDS` 64-bit words, `8 * KEY_WORDS` bytes packed little-endian, the way
a host buffer of fixed-width keys reads as `uint64`. The row out is the
leading `DIGEST_WORDS` words of the digest, packed the same way. One row in
is one row out, and no state is kept across rows. `dau_crypt.sha256` packs
keys into stream words and unpacks digests from them.

| Parameter      | Default | Range  | Meaning                                  |
| -------------- | ------- | ------ | ---------------------------------------- |
| `KEY_WORDS`    | 2       | 1 to 6 | Width of the row in, in 64-bit words     |
| `DIGEST_WORDS` | 4       | 1 to 4 | Leading digest words kept in the row out |

`KEY_WORDS` is 1 to 6 for `sha256` and `hmac-sha256`, 7 to 14 for
`sha256-two-block` (default 8), and 1 to 16 for `keccak256` and `sha3-256`.
A row of at most 48 bytes pads into one 512-bit SHA-256 block and a row of
56 to 112 bytes into two. A row of at most 128 bytes pads into one 136-byte
Keccak block. All five cores are silent on success. A row torn by `input_last` before its last word is `ERR_STREAM`
(2), reported once the rows already forwarded have left.

`sha256` and `hmac-sha256` share one row stage, `sha256-rows`
(`dau_sha256_rows.sv`): the intake, a pipeline of 64 rounds per compression
with one round to a stage, and the row queue. With a ready sink they take a
row every `max(KEY_WORDS, DIGEST_WORDS)` cycles.

`sha256-two-block` runs both of a row's compressions in one 64-round
pipeline, the `dau_sha256_compress` module of `sha256-rows`, and takes its
intake and row queue from `digest-rows` (`dau_digest_rows.sv`). A row goes
through the pipeline twice, so with a ready sink the core takes a row every
`max(KEY_WORDS, DIGEST_WORDS)` cycles, at least 7.

`keccak256` and `sha3-256` share the row stage `keccak-rows`
(`dau_keccak_rows.sv`), which also takes its intake and row queue from
`digest-rows`. The 24 rounds of Keccak-f[1600] run in
a ring of 8 round units, and a row goes round 3 times. A row enters the ring
only on every third cycle, so with a ready sink these cores take a row every
`max(KEY_WORDS, DIGEST_WORDS, 3)` cycles.

The row stages are declared as dependencies of the cores and are not placed
in a lane by themselves.

## `sha256`

Replaces each row with the leading words of its SHA-256 digest. A row costs
one compression. The golden is `dau_crypt.sha256:sha256_digest`, which calls
`hashlib`.

## `sha256-two-block`

Replaces each row of 56 to 112 bytes with the leading words of its SHA-256
digest. A row costs two compressions: the first from the SHA-256 IV over the
first block, and the second from its result over the second block. The
golden is `dau_crypt.sha256:sha256_digest`, the same as for `sha256`.

## `hmac-sha256`

Replaces each row with the leading words of its HMAC-SHA256 (RFC 2104) under
a key fixed for the job. A row costs two compressions: the inner one over the
padded message and the outer one over the padded inner digest. The two run in
separate 64-round pipelines in series, so the rate is the same as `sha256`'s.

The key reaches the core as two 256-bit config ports. `cfg_inner` is the
SHA-256 state after compressing the key's ipad block, and `cfg_outer` the
state after its opad block, each with `H[i]` at bits `32 * i`. The host
computes them once per key with
`dau_crypt.hmac_sha256:hmac_sha256_midstates`. A key longer than 64 bytes is
hashed first, as RFC 2104 specifies. The golden,
`dau_crypt.hmac_sha256:hmac_sha256_digest`, computes a row from the two
states the way the core does, and the tests check it against Python's
`hmac`.

The ports are read as each row passes, so they must not change while rows
are in flight. In a reconfigurable design they are config registers that the
host writes before a job. The key's two states are held in those registers
for the life of a job and after it, until the host writes new values, and
the register window reads them back. Anyone who can read them can compute
the HMAC of any message under the key. In a design that is not
reconfigurable they are constants built into the bitstream. The core has no
side-channel hardening.

## `keccak256`

Replaces each row with the leading words of its Keccak-256 digest, the
original Keccak padding (first padding byte 0x01) that Ethereum uses. A row
costs one Keccak-f[1600] permutation. The golden is
`dau_crypt.keccak:keccak256_digest`. `hashlib` has no Keccak-256, so the
golden runs the permutation in Python. The tests check it against published
Keccak-256 digests, and against `hashlib` through SHA3-256, which differs
only in the padding byte.

## `sha3-256`

Replaces each row with the leading words of its SHA3-256 (FIPS 202) digest
(first padding byte 0x06). A row costs one Keccak-f[1600] permutation. The
golden is `dau_crypt.keccak:sha3_256_digest`, which calls `hashlib`.

## Resource points

Out-of-context synthesis at the default parameters (`KEY_WORDS` 2,
`DIGEST_WORDS` 4), all meeting timing. `sha256-two-block`, `keccak256` and
`sha3-256` have not been synthesized yet, so they price no design. `sha256-rows` is counted inside each
core.

| Core          | Part                  | Clock (ns) | LUT    | FF     | WNS (ns) |
| ------------- | --------------------- | ---------- | ------ | ------ | -------- |
| `sha256`      | `xc7a200tfbg484-2`    | 8.0        | 25,063 | 23,369 | 1.829    |
| `sha256`      | `xc7k325tffg900-2`    | 6.66667    | 25,084 | 23,369 | 2.428    |
| `sha256`      | `xc7k325tffg900-2`    | 8.0        | 25,024 | 23,369 | 3.761    |
| `sha256`      | `xcvu9p-flgb2104-2-i` | 8.0        | 24,949 | 23,365 | 5.516    |
| `hmac-sha256` | `xc7a200tfbg484-2`    | 8.0        | 51,066 | 48,369 | 1.829    |
| `hmac-sha256` | `xc7k325tffg900-2`    | 6.66667    | 51,097 | 48,369 | 2.428    |
| `hmac-sha256` | `xc7k325tffg900-2`    | 8.0        | 51,095 | 48,369 | 3.761    |
| `hmac-sha256` | `xcvu9p-flgb2104-2-i` | 8.0        | 50,953 | 48,357 | 5.516    |

Neither core uses block RAM or DSPs.

## Host expressions

Polars has no digest expressions, so `dau_crypt` provides one for each core.
Each computes on the host, through `map_batches`, the bytes its core
computes. All but `keccak256_expression` use `hashlib`, and
`keccak256_expression` runs the permutation in Python, which is far slower:

```python
import polars as pl

import dau_crypt

frame = pl.DataFrame({"customer_id": [17, 42, None]})
pseudonyms = frame.select(dau_crypt.hmac_sha256_expression(pl.col("customer_id"), b"secret key", key_words=1, digest_words=1))
digests = frame.select(dau_crypt.sha256_expression(pl.col("customer_id"), key_words=1))
```

| Function                                                       | Core               |
| -------------------------------------------------------------- | ------------------ |
| `sha256_expression(expr, key_words, digest_words=4)`           | `sha256`           |
| `sha256_two_block_expression(expr, key_words, digest_words=4)` | `sha256-two-block` |
| `hmac_sha256_expression(expr, key, key_words, digest_words=4)` | `hmac-sha256`      |
| `keccak256_expression(expr, key_words, digest_words=4)`        | `keccak256`        |
| `sha3_256_expression(expr, key_words, digest_words=4)`         | `sha3-256`         |

A value of `expr` is one row: a binary value of exactly `8 * key_words`
bytes, or, with `key_words` 1, a 64-bit integer as its eight little-endian
bytes, which is the stream word the core reads. Any other length or type is
an error. The result is a binary column of the leading `8 * digest_words`
bytes of the digest, and a null stays null.

The function given to `map_batches` is a `Sha256Digest`,
`Sha256TwoBlockDigest`, `HmacSha256Digest`, `Keccak256Digest` or `Sha3_256Digest`, and polars keeps
it in the query plan. Its `core`,
`parameters` and `config` attributes give the core, the module parameters
and the config port values that a design would place the core with. For
HMAC the config values are the key's two midstates as 256-bit literals. The
key is part of the expression, so it is also in any serialized plan. No tile
maps these expressions onto the cores yet, so a query runs them on the host.
