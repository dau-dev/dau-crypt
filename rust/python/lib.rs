use ::dau_crypt::dice::Filter;
use ::dau_crypt::HmacSha256;
use polars::prelude::*;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::PyBytes;
use pyo3_polars::derive::polars_expr;
use pyo3_polars::error::PyPolarsErr;
use pyo3_polars::export::polars_core::runtime::THREAD_POOL;
use pyo3_polars::PySeries;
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

type DigestFn = Box<dyn Fn(&[u8]) -> [u8; 32]>;

/// The digest function of the expression named `function`, under `key`
/// for `hmac_sha256` only.
fn digest_function(function: &str, key: Option<&[u8]>) -> PyResult<DigestFn> {
    Ok(match (function, key) {
        ("sha256", None) => Box::new(::dau_crypt::sha256),
        ("keccak256", None) => Box::new(::dau_crypt::keccak256),
        ("sha3_256", None) => Box::new(::dau_crypt::sha3_256),
        ("hmac_sha256", Some(key)) => {
            let mac = HmacSha256::new(key);
            Box::new(move |data| mac.digest(data))
        }
        ("hmac_sha256", None) => {
            return Err(PyValueError::new_err("dau_crypt.hmac_sha256 takes a key"))
        }
        ("sha256" | "keccak256" | "sha3_256", Some(_)) => {
            return Err(PyValueError::new_err(format!(
                "dau_crypt.{function} takes no key"
            )))
        }
        _ => {
            return Err(PyValueError::new_err(format!(
                "dau_crypt has no digest {function:?}: it has sha256, hmac_sha256, keccak256 and sha3_256"
            )))
        }
    })
}

/// What the expression named `function` gives a Series, computed on it
/// directly.
#[pyfunction]
#[pyo3(signature = (function, values, key=None))]
fn digest_series(function: &str, values: PySeries, key: Option<&[u8]>) -> PyResult<PySeries> {
    let digest = digest_function(function, key)?;
    let out = digest_column(&[values.0], function, digest).map_err(PyPolarsErr::from)?;
    Ok(PySeries(out))
}

/// The digest `function` gives each buffer, in order, with None for None.
#[pyfunction]
#[pyo3(signature = (function, values, key=None))]
fn digest_buffers<'py>(
    py: Python<'py>,
    function: &str,
    values: Vec<Option<PyBackedBytes>>,
    key: Option<&[u8]>,
) -> PyResult<Vec<Option<Bound<'py, PyBytes>>>> {
    let digest = digest_function(function, key)?;
    Ok(values
        .iter()
        .map(|value| value.as_ref().map(|data| PyBytes::new(py, &digest(data))))
        .collect())
}

#[pymodule]
fn dau_crypt(m: &Bound<PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(digest_series, m)?)?;
    m.add_function(wrap_pyfunction!(digest_buffers, m)?)?;
    Ok(())
}

/// The filters of a Binary column, nulls left out, as 16 little-endian
/// words each.
fn filters(column: &Series, what: &str) -> PolarsResult<Vec<Filter>> {
    if column.dtype() != &DataType::Binary {
        polars_bail!(InvalidOperation: "dau_crypt.dice_matches compares Binary filters, not a {what} of {}", column.dtype());
    }
    column
        .binary()?
        .iter()
        .flatten()
        .map(|bytes| {
            let Ok(bytes) = <&[u8; 128]>::try_from(bytes) else {
                polars_bail!(InvalidOperation: "dau_crypt.dice_matches compares filters of 128 bytes, not a {what} value of {} bytes", bytes.len());
            };
            let (words, _) = bytes.as_chunks::<8>();
            Ok(std::array::from_fn(|word| u64::from_le_bytes(words[word])))
        })
        .collect()
}

fn dice_matches_field(input_fields: &[Field]) -> PolarsResult<Field> {
    Ok(Field::new(
        input_fields[0].name().clone(),
        DataType::List(Box::new(DataType::UInt32)),
    ))
}

#[derive(Deserialize)]
struct DiceKwargs {
    numerator: u32,
    denominator: u32,
}

/// For each filter of the first input, the rows of the library whose Dice
/// coefficient with it is at least `numerator / denominator`. The library
/// is the one value of the second input, a list of filters.
#[polars_expr(output_type_func=dice_matches_field)]
fn dice_matches(inputs: &[Series], kwargs: DiceKwargs) -> PolarsResult<Series> {
    let (column, library) = (&inputs[0], &inputs[1]);
    if kwargs.numerator == 0 || kwargs.numerator > kwargs.denominator || kwargs.denominator > 127 {
        polars_bail!(InvalidOperation: "dau_crypt.dice_matches takes a threshold P/D with 0 < P/D <= 1 and D <= 127, not {}/{}", kwargs.numerator, kwargs.denominator);
    }
    let queries = filters(column, "column")?;
    let library = match library.dtype() {
        DataType::List(_) if library.len() == 1 => library.list()?.get_as_series(0),
        _ => None,
    };
    let Some(library) = library else {
        polars_bail!(InvalidOperation: "dau_crypt.dice_matches takes its library as one list of filters");
    };
    if library.null_count() > 0 {
        polars_bail!(InvalidOperation: "dau_crypt.dice_matches takes a library with no nulls");
    }
    let library = filters(&library, "library")?;
    let matches = THREAD_POOL.install(|| {
        ::dau_crypt::dice::dice_matches(&queries, &library, kwargs.numerator, kwargs.denominator)
    });
    let mut out = ListPrimitiveChunkedBuilder::<UInt32Type>::new(
        column.name().clone(),
        column.len(),
        matches.indices.len(),
        DataType::UInt32,
    );
    let mut query = 0;
    for value in column.binary()?.iter() {
        if value.is_some() {
            out.append_slice(matches.row(query));
            query += 1;
        } else {
            out.append_null();
        }
    }
    Ok(out.finish().into_series())
}
