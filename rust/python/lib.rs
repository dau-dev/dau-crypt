use ::dau_crypt::HmacSha256;
use polars::prelude::*;
use pyo3_polars::derive::polars_expr;
use serde::Deserialize;

/// The 32-byte `digest` of each value of the one input: a Binary value is
/// hashed as its bytes, and an Int64 or UInt64 value as its eight
/// little-endian bytes, the stream word a core reads. A null stays null.
fn digest_column(
    inputs: &[Series],
    function: &str,
    digest: impl Fn(&[u8]) -> [u8; 32],
) -> PolarsResult<Series> {
    let input = &inputs[0];
    let out: BinaryChunked = match input.dtype() {
        DataType::Binary => input
            .binary()?
            .iter()
            .map(|value| value.map(&digest))
            .collect(),
        DataType::Int64 => input
            .i64()?
            .iter()
            .map(|value| value.map(|word| digest(&word.to_le_bytes())))
            .collect(),
        DataType::UInt64 => input
            .u64()?
            .iter()
            .map(|value| value.map(|word| digest(&word.to_le_bytes())))
            .collect(),
        dtype => {
            polars_bail!(InvalidOperation: "dau_crypt.{function} hashes a Binary, Int64 or UInt64 column, not {dtype}")
        }
    };
    Ok(out.with_name(input.name().clone()).into_series())
}

#[polars_expr(output_type = Binary)]
fn sha256(inputs: &[Series]) -> PolarsResult<Series> {
    digest_column(inputs, "sha256", ::dau_crypt::sha256)
}

#[derive(Deserialize)]
struct HmacKwargs {
    #[serde(with = "serde_bytes")]
    key: Vec<u8>,
}

#[polars_expr(output_type = Binary)]
fn hmac_sha256(inputs: &[Series], kwargs: HmacKwargs) -> PolarsResult<Series> {
    let mac = HmacSha256::new(&kwargs.key);
    digest_column(inputs, "hmac_sha256", |data| mac.digest(data))
}

#[polars_expr(output_type = Binary)]
fn keccak256(inputs: &[Series]) -> PolarsResult<Series> {
    digest_column(inputs, "keccak256", ::dau_crypt::keccak256)
}

#[polars_expr(output_type = Binary)]
fn sha3_256(inputs: &[Series]) -> PolarsResult<Series> {
    digest_column(inputs, "sha3_256", ::dau_crypt::sha3_256)
}
