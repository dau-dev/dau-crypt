# Develop and contribute

Contributions are welcome under the
[Apache 2.0 license](https://github.com/dau-dev/dau-crypt/blob/main/LICENSE).
Every commit needs a Developer Certificate of Origin sign-off
(`git commit -s`).

## Set up

```bash
git clone https://github.com/dau-dev/dau-crypt.git
cd dau-crypt
make develop
```

`make develop` installs the package in editable mode with its development
dependencies, which include `dau-sim` and `cocotb` for the benches. It also
compiles the library of polars expressions from `rust/` into the package
directory, so it needs a Rust toolchain, and it installs `rustfmt`, `clippy`,
`cargo-nextest` and `cargo-llvm-cov` for the Rust lints and tests. `make`
with no arguments lists the targets.

The benches need Verilator on `PATH`, as `verilator` or `verilator-cli`.
Nothing in this repository needs Vivado.

## Lint, type-check, test

```bash
make lint       # clippy, rustfmt, ruff, mdformat and codespell
make checks     # distribution check and ty
make coverage   # the Python suite and the Rust tests, with coverage
python -m pytest -v -rs dau_crypt/tests/test_benches.py   # the cocotb benches
```

After a change under `rust/`, rebuild the library with `make build` or
`make develop` before running the Python tests. They call the library in the
package directory, which is the one built last.

`dau_crypt/tests/test_benches.py` builds and simulates the bench of each
operator core in the `dau-crypt` group. It skips when Verilator is missing, so check the
summary for skips before you rely on a green run. CI runs it in its own job
with Verilator installed.

On pull requests and on `main`, CI installs `dau-core` from its `main`
branch, so a change here can depend on a `dau-core` change that has merged
but has not been released. Tagged builds use the released versions.

Run `make lint`, `make checks` and `make coverage` before opening a pull
request, and the benches as well when the change touches HDL.

## Documentation

The pages under `docs/src` and the README make up the documentation site. It
is built with [yardang](https://github.com/python-project-templates/yardang)
from `[tool.yardang]` in `pyproject.toml`, which lists the pages in order, and
the docs workflow publishes it to GitHub Pages after each green build on
`main`. To build it locally:

```bash
uv pip install "yardang[themes]"
yardang build
```

The site is written to `docs/html`.

## Pull requests

Open a pull request against `main`. A draft is fine while the change is in
progress. Squash into logical commits, all signed, and open an issue first
for anything larger than a fix.
