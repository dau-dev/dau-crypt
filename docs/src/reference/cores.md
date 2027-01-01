# Cores and host expressions

The cores and the tiles in the `dau-crypt` group, declared in
`dau_crypt/config/dau-crypt/cores.yaml`. Select the group with
`+dau-crypt=cores`.

The five digest cores are row stages with the same row contract. A row in is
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
Keccak block. All five digest cores are silent on success. A row torn by `input_last` before its last word is `ERR_STREAM`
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
are in flight. The core declares both as ports a job sets (`job_config`), so
in any design they are config registers that the host writes before a job,
256 bits each (`config_widths`), and a design binds zeros there: the key is
no part of a bitstream and one design serves any key. The key's two states
are held in those registers for the life of a job, and the register window
reads them back until the host clears them. The simulated job dau-polars
runs writes them last before the job and writes zero once it is over,
finished or failed. Anyone who can read them in that time can compute the
HMAC of any message under the key. The core has no side-channel hardening.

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

## `popcount-similarity`

Compares 1,024-bit bit vectors, such as the Bloom filters of record linkage
or molecular fingerprints, with a tile of library vectors in on-chip memory,
and emits one record for each pair that passes a threshold. With
`c = popcount(q & l)`, `pq = popcount(q)` and `pl = popcount(l)`, query `q`
and tile row `l` pass when `ACOEF * c >= P * (pq + pl)`. Dice >= P/D is
`ACOEF = 2 * D` and Tanimoto >= P/D is `ACOEF = P + D`, with `ACOEF` and `P`
8-bit. The arithmetic is integer and has no division. Two all-zero vectors
pass, so the core masks unused query slots and tile rows by count. The golden
is `dau_crypt.golden.popcount_similarity:popcount_similarity_records`, and
`popcount_similarity_image` in the same module builds the LOAD image.

| Parameter | Default | Range                        | Meaning                                        |
| --------- | ------- | ---------------------------- | ---------------------------------------------- |
| `K`       | 32      | 2 or more, a multiple of `G` | Queries compared with each tile row in a cycle |
| `G`       | 16      | A power of two, 2 or more    | Engines that share one hit FIFO                |
| `ROWS`    | 256     | A power of two, 2 or more    | Depth of the tile memory, in vectors           |

A vector is 16 64-bit words, word 0 being bits 63..0. A LOAD batch
(`cfg_load` 1) writes the tile and its settings, which serve every row batch
until the next LOAD:

| Words            | Bits  | Field                                            |
| ---------------- | ----- | ------------------------------------------------ |
| 0                | 7..0  | `ACOEF`                                          |
| 0                | 15..8 | `P`                                              |
| 1                | 63..0 | `count`, the number of tile rows, 0 to `ROWS`    |
| 2                | 63..0 | `limit`, the most records one row batch may emit |
| 3 to 7           |       | Reserved, zero                                   |
| `8 + 16 * r + w` | 63..0 | Bits `64 * w + 63` to `64 * w` of tile row `r`   |

An image of any length other than `8 + 16 * count` words, or with `count`
above `ROWS`, is `ERR_LOAD` (3) and leaves no tile row loaded. A good image
closes out with a success status.

A row batch (`cfg_load` 0) is query vectors, numbered from 0 in the order
they arrive. Each passing pair is one 64-bit record out, the query index in
bits 31..0 and the tile row in bits 63..32. Records leave in the order the
compares find them, which is no set order, so the golden returns a set. The
core is silent on success: `output_last` rides the batch's last record, and a
batch in which no pair passes closes out with a success status, since a
batch of no records cannot be put on the stream. Placed in front of
`record-terminal`, the core's records are the lane's result. Errors close the
batch out once the records already forwarded have left. A query torn by
`input_last` is `ERR_STREAM` (2). A passing pair beyond `limit` is
`ERR_LIMIT` (4): the first `limit` records are forwarded, later ones are
dropped, and the rest of the batch's input is consumed. A `limit` of 0 allows no
record.

The core gathers `K` queries in one half of a double buffer, shifts them into
a chain of `K` compare engines, and replays tile rows 0 to `count - 1` past
them, one row a cycle. The next `K` queries arrive in the other half while
the current ones are compared, so `K` queries cost
`max(16 * K, K + count + 4)` cycles, and the input takes a word every cycle
while `count <= 15 * K - 4`. A final group of fewer than `K` queries is
compared too, and its unused slots emit no record. The registry declares an
ingest of one row every 16 cycles, the rate of the first regime. Above it the
rate is `K / (K + count + 4)` rows a cycle, which depends on the loaded
`count` and cannot be declared. At the default shape every `count` the tile
allows is in the first regime.

The tile is 16 banks of `ROWS` 64-bit words and the query buffer 16 banks of
`2 * 2**ceil(log2(K))` 64-bit words, both written for ordinary RAM inference.
Each engine takes its product `ACOEF * c` in a DSP.

## Resource points

Out-of-context synthesis at `DIGEST_WORDS` 4 and the `KEY_WORDS` shown, all
meeting timing. A design is priced only where each of its cores has a point
for its part, clock and parameters. `sha256-rows`, `digest-rows` and
`keccak-rows` are counted inside each core.

| Core               | `KEY_WORDS` | Part                  | Clock (ns) | LUT    | FF     | WNS (ns) |
| ------------------ | ----------- | --------------------- | ---------- | ------ | ------ | -------- |
| `sha256`           | 1           | `xc7a200tfbg484-2`    | 8          | 24,810 | 23,145 | 1.829    |
| `sha256`           | 1           | `xc7k325tffg900-2`    | 6.66667    | 24,806 | 23,145 | 2.428    |
| `sha256`           | 1           | `xc7k325tffg900-2`    | 8          | 24,771 | 23,145 | 3.761    |
| `sha256`           | 1           | `xcvu9p-flgb2104-2-i` | 8          | 24,694 | 23,141 | 5.516    |
| `sha256`           | 1           | `xcvu9p-flgb2104-2-i` | 5          | 24,905 | 23,141 | 2.539    |
| `sha256`           | 2           | `xc7a200tfbg484-2`    | 8          | 25,063 | 23,369 | 1.829    |
| `sha256`           | 2           | `xc7k325tffg900-2`    | 6.66667    | 25,084 | 23,369 | 2.428    |
| `sha256`           | 2           | `xc7k325tffg900-2`    | 8          | 25,024 | 23,369 | 3.761    |
| `sha256`           | 2           | `xcvu9p-flgb2104-2-i` | 8          | 24,949 | 23,365 | 5.516    |
| `sha256`           | 2           | `xcvu9p-flgb2104-2-i` | 5          | 25,175 | 23,365 | 2.539    |
| `sha256-two-block` | 8           | `xc7a200tfbg484-2`    | 8          | 26,979 | 26,502 | 1.829    |
| `sha256-two-block` | 8           | `xc7k325tffg900-2`    | 6.66667    | 27,005 | 26,502 | 2.428    |
| `sha256-two-block` | 8           | `xc7k325tffg900-2`    | 8          | 26,975 | 26,502 | 3.761    |
| `sha256-two-block` | 8           | `xcvu9p-flgb2104-2-i` | 8          | 26,955 | 26,502 | 5.516    |
| `sha256-two-block` | 8           | `xcvu9p-flgb2104-2-i` | 5          | 27,199 | 26,502 | 2.538    |
| `hmac-sha256`      | 1           | `xc7a200tfbg484-2`    | 8          | 50,906 | 48,145 | 1.829    |
| `hmac-sha256`      | 1           | `xc7k325tffg900-2`    | 6.66667    | 50,936 | 48,145 | 2.428    |
| `hmac-sha256`      | 1           | `xc7k325tffg900-2`    | 8          | 50,934 | 48,145 | 3.761    |
| `hmac-sha256`      | 1           | `xcvu9p-flgb2104-2-i` | 8          | 50,793 | 48,133 | 5.516    |
| `hmac-sha256`      | 1           | `xcvu9p-flgb2104-2-i` | 5          | 50,926 | 48,133 | 2.538    |
| `hmac-sha256`      | 2           | `xc7a200tfbg484-2`    | 8          | 51,066 | 48,369 | 1.829    |
| `hmac-sha256`      | 2           | `xc7k325tffg900-2`    | 6.66667    | 51,097 | 48,369 | 2.428    |
| `hmac-sha256`      | 2           | `xc7k325tffg900-2`    | 8          | 51,095 | 48,369 | 3.761    |
| `hmac-sha256`      | 2           | `xcvu9p-flgb2104-2-i` | 8          | 50,953 | 48,357 | 5.516    |
| `hmac-sha256`      | 2           | `xcvu9p-flgb2104-2-i` | 5          | 51,095 | 48,357 | 2.538    |
| `keccak256`        | 2           | `xc7a200tfbg484-2`    | 8          | 18,452 | 13,051 | 4.889    |
| `keccak256`        | 2           | `xc7k325tffg900-2`    | 6.66667    | 18,452 | 13,051 | 4.519    |
| `keccak256`        | 2           | `xc7k325tffg900-2`    | 8          | 18,452 | 13,051 | 5.852    |
| `keccak256`        | 2           | `xcvu9p-flgb2104-2-i` | 8          | 18,403 | 13,051 | 6.583    |
| `keccak256`        | 2           | `xcvu9p-flgb2104-2-i` | 5          | 18,403 | 13,051 | 3.583    |
| `sha3-256`         | 2           | `xc7a200tfbg484-2`    | 8          | 18,443 | 13,051 | 4.889    |
| `sha3-256`         | 2           | `xc7k325tffg900-2`    | 6.66667    | 18,443 | 13,051 | 4.519    |
| `sha3-256`         | 2           | `xc7k325tffg900-2`    | 8          | 18,443 | 13,051 | 5.852    |
| `sha3-256`         | 2           | `xcvu9p-flgb2104-2-i` | 8          | 18,402 | 13,051 | 6.583    |
| `sha3-256`         | 2           | `xcvu9p-flgb2104-2-i` | 5          | 18,402 | 13,051 | 3.583    |

None of these cores uses block RAM or DSPs. `popcount-similarity` has no
resource point yet, so it prices no design until it is measured.

## Tiles

A tile states the polars expression a core computes, so a query compiler can
place the core for it. The group declares two.

### `sha256-digest`

Replaces each row with the SHA-256 digest of its value. The column's value is
the core's whole input record (`source: row-record`) and the record the core
returns is the result (`record: true`), so the tile wires no config port. The
core is built to read the records the column stages as. A column of 64-bit
integers is one word a row, `KEY_WORDS` 1, hashed as its eight little-endian
bytes. A Binary column whose values are all `8 * KEY_WORDS` bytes is
`KEY_WORDS` words a row, the bytes packed little-endian as the core reads a
key, for `KEY_WORDS` from 1 to its maximum of 6, which is 48 bytes. The four
words of the digest read back as 32 bytes. One row comes out for each row in,
in the order staged.

| Field | Value    |
| ----- | -------- |
| Kind  | `map`    |
| Cores | `sha256` |

- `dau_crypt.sha256(pl.col("message"))`, importing `dau_crypt`

dau-polars lowers a query onto the tile where the expression is the one
expression of a `select` or a `with_columns` over the staged table. For a
`with_columns` the card reads only the hashed column and the host writes the
digests among the table's own columns. Anywhere else in a query the
expression runs on the host. So does a column with a null, and a Binary
column whose values are empty, of mixed lengths, not a multiple of 8 bytes, or
longer than 48 bytes. The design is built per `KEY_WORDS` and is priced at
the `KEY_WORDS` its core has a resource point for, 1 and 2; at any other it
simulates but is not priced.

On a board that reads wide beats and has proven a fan-out, dau-polars builds
as many lanes of the core as its `ingest` says a front of one record a cycle
can feed, four, behind `key-mask-dispatcher` and `record-gearbox`, for values
of up to 32 bytes, the widest record the dispatcher takes whole. A value goes
to the lane the low bits of its first word name, and the host puts the
digests back in row order. That design simulates and is not priced:
`record-gearbox` and the dispatcher's whole-record input are measured at
records of three words only. Each row returns four words through the lanes'
shared 64-bit result writer, which bounds the rate before the cores do.

### `hmac-sha256-digest`

Replaces each row with the HMAC-SHA256 of its value under a key. The value is
staged and the digest read back as for `sha256-digest`, and a query lowers
onto the tile in the same places. The key is the `key` argument of the
expression and is no part of the design. The tile names
`dau_crypt.golden.hmac_sha256:hmac_sha256_midstates` as the function that
turns it into the values of `cfg_inner` and `cfg_outer`, which the design
binds to zero. The host sets them for the job and clears them after it, so
one built design serves any key.

| Field     | Value         |
| --------- | ------------- |
| Kind      | `map`         |
| Cores     | `hmac-sha256` |
| Arguments | `key`         |

- `dau_crypt.hmac_sha256(pl.col("message"), key=key)`, importing `dau_crypt`

A query's key is in its plan, as polars writes a plugin call's keyword
arguments there. dau-polars holds it only to set the job up: it is in no
printed or serialized plan, no residue, no design, and no file of a build.

## Host expressions

Polars has no digest expressions, so `dau_crypt` provides one for each
digest the cores compute. Each is a native polars expression, also called an
expression plugin: a function in the library compiled from `rust/` with the
RustCrypto `sha2`, `sha3` and `hmac` crates, which polars calls on the host
with no card and no other dau package. The query plan records it as an
`FfiPlugin` node whose `symbol` is the function's name and whose `kwargs`
are its keyword arguments, so a compiler that reads the plan can tell which
digest a query computes. The `sha256-digest` and `hmac-sha256-digest` tiles
map `sha256` and `hmac_sha256` onto their cores. No tile maps the other two
yet, so a query runs them on the host.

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
one of the host functions without it raises an `ImportError` saying that the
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

## Dice matching

`dau_crypt.dice_matches(expr, library, threshold)` is the comparison step of
privacy-preserving record linkage. Each record's identifiers are encoded into
a 1,024-bit Bloom filter, stored as a 128-byte Binary value, and two records
are a candidate match when the Dice coefficient of their filters is at least a
threshold. For each filter of `expr`, the expression returns the row indices
of the filters in `library` that match it, ascending, as a `List(UInt32)`
column. It runs on the host, on all cores, with no card.

```python
import polars as pl

import dau_crypt

library = pl.Series([bytes(128), b"\x0f" * 128, b"\xff" * 128], dtype=pl.Binary)
frame = pl.DataFrame({"filter": pl.Series([b"\x0f" * 128, b"\x07" * 128, None], dtype=pl.Binary)})
matches = frame.select(dau_crypt.dice_matches("filter", library, 0.8))  # [[1], [1], None]
pairs = (
    frame.with_row_index("query")
    .select("query", row=dau_crypt.dice_matches("filter", library, 0.8))
    .explode("row")
    .drop_nulls()
)
```

With `c` the number of bits set in both filters, `pa` and `pb` the number set
in each, and `threshold` equal to `P/D` in lowest terms, a pair matches when
`2 * D * c >= P * (pa + pb)`. The rule uses integers only, so every
implementation of it gives the same answer.
`dau_crypt.golden.similarity:dice_matches` is its plain Python form. Two
all-zero filters match.

`threshold` is a `fractions.Fraction` `P/D` with `0 < P/D <= 1` and
`D <= 127`, or a float equal to such a fraction: 0.75 is 3/4 and 0.8 is 4/5.
Any other threshold raises a `ValueError`. `P` and `D` are the plugin's
keyword arguments `numerator` and `denominator`. The library is its second
input, a literal list of one row, so a serialized plan includes the library.

`expr` and `library` are Binary, and every value is 128 bytes. A null filter
gives a null. A value of another length, another dtype, or a null in
`library` is an error when the query runs.

The library is sorted by popcount and cut into tiles of 256 rows, and each
tile is transposed into 1,024 bit planes. A query adds the planes of its set
bits, rarest first, into bit-sliced carry-save counters, one for each row of
the tile, and compares all 256 counters with the threshold in one bit-sliced
step. It leaves a tile as soon as no row can meet the threshold with the bits
it has left to add. On x86-64 the inner loop uses AVX2 when the CPU has it
and 128-bit vectors when it does not. On arm64 it uses NEON. The work runs on
a thread pool that `POLARS_MAX_THREADS` sizes the same way as polars' own.
The streaming engine calls the expression once for each morsel, and each call
prepares the library again, which adds the most to a short frame.
