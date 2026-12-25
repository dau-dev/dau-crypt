# Cores and host expressions

The cores in the `dau-crypt` group, declared in
`dau_crypt/config/dau-crypt/cores.yaml`. Select the group with
`+dau-crypt=cores`.

All five cores are row stages with the same row contract. A row in is
`KEY_WORDS` 64-bit words, `8 * KEY_WORDS` bytes packed little-endian, the way
a host buffer of fixed-width keys reads as `uint64`. The row out is the
leading `DIGEST_WORDS` words of the digest, packed the same way. One row in
is one row out, and no state is kept across rows. `dau_crypt.golden.sha256` packs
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
one compression. The golden is `dau_crypt.golden.sha256:sha256_digest`, which calls
`hashlib`.

## `sha256-two-block`

Replaces each row of 56 to 112 bytes with the leading words of its SHA-256
digest. A row costs two compressions: the first from the SHA-256 IV over the
first block, and the second from its result over the second block. The
golden is `dau_crypt.golden.sha256:sha256_digest`, the same as for `sha256`.

## `hmac-sha256`

Replaces each row with the leading words of its HMAC-SHA256 (RFC 2104) under
a key fixed for the job. A row costs two compressions: the inner one over the
padded message and the outer one over the padded inner digest. The two run in
separate 64-round pipelines in series, so the rate is the same as `sha256`'s.

The key reaches the core as two 256-bit config ports. `cfg_inner` is the
SHA-256 state after compressing the key's ipad block, and `cfg_outer` the
state after its opad block, each with `H[i]` at bits `32 * i`. The host
computes them once per key with
`dau_crypt.golden.hmac_sha256:hmac_sha256_midstates`. A key longer than 64 bytes is
hashed first, as RFC 2104 specifies. The golden,
`dau_crypt.golden.hmac_sha256:hmac_sha256_digest`, computes a row from the two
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
`dau_crypt.golden.keccak:keccak256_digest`. `hashlib` has no Keccak-256, so the
golden runs the permutation in Python. The tests check it against published
Keccak-256 digests, and against `hashlib` through SHA3-256, which differs
only in the padding byte.

## `sha3-256`

Replaces each row with the leading words of its SHA3-256 (FIPS 202) digest
(first padding byte 0x06). A row costs one Keccak-f[1600] permutation. The
golden is `dau_crypt.golden.keccak:sha3_256_digest`, which calls `hashlib`.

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

Polars has no digest expressions, so `dau_crypt` provides one for each
digest the cores compute. Each is a native polars expression, also called an
expression plugin: a function in the library compiled from `rust/` with the
RustCrypto `sha2`, `sha3` and `hmac` crates, which polars calls on the host
with no card and no other dau package. The query plan records it as an
`FfiPlugin` node whose `symbol` is the function's name and whose `kwargs`
are its keyword arguments, so a compiler that reads the plan can tell which
digest a query computes. No tile maps these expressions onto the cores yet,
so a query runs them on the host.

```python
import polars as pl

import dau_crypt

frame = pl.DataFrame({"customer_id": [17, 42, None]})
pseudonyms = frame.select(dau_crypt.hmac_sha256("customer_id", b"secret key"))
digests = frame.select(dau_crypt.sha256(pl.col("customer_id")))
```

| Function                 | Digest                        | Cores with the same digest   |
| ------------------------ | ----------------------------- | ---------------------------- |
| `sha256(expr)`           | SHA-256                       | `sha256`, `sha256-two-block` |
| `hmac_sha256(expr, key)` | HMAC-SHA256 under `key`       | `hmac-sha256`                |
| `keccak256(expr)`        | Keccak-256 (Ethereum padding) | `keccak256`                  |
| `sha3_256(expr)`         | SHA3-256                      | `sha3-256`                   |

`expr` is a polars expression or a column name. A Binary value of any length
is hashed as its bytes, and an Int64 or UInt64 value as its eight
little-endian bytes, which is the stream word the cores read. Any other dtype
is an error that gives the dtype. The result is a Binary column of the full
32-byte digest, and a null stays null. The HMAC key is one of the plugin's
keyword arguments, so it is in any serialized plan.

The compiled library is built into the package directory, as
`dau_crypt.abi3.so` on Linux and macOS and `dau_crypt.pyd` on Windows.
`import dau_crypt`, the config group and the goldens work without it. Calling
one of the four functions without it raises an `ImportError` saying that the
native library is not built.

Host time per row, for 6,000,000 random 32-byte Binary values with polars
2.2.0 on an Apple M5 Pro (18 cores), best of five runs. `DataFrame.select`
runs the expression on one thread over a column of one chunk, and the
streaming engine (`collect(engine="streaming")`) splits the column across
its 18 threads.

| Function      | `DataFrame.select` (ns/row) | Streaming engine (ns/row) |
| ------------- | --------------------------- | ------------------------- |
| `sha256`      | 17.9                        | 1.6                       |
| `hmac_sha256` | 36.0                        | 2.9                       |
| `keccak256`   | 121.1                       | 8.6                       |
| `sha3_256`    | 121.2                       | 8.1                       |
