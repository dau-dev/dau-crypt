# How to add a core

This guide adds a core to the `dau-crypt` config group and tests it in
simulation against its golden. dau-core's guide,
[how to add an operator core](https://github.com/dau-dev/dau-core/blob/main/docs/src/how-to/add-an-operator-core.md),
covers the stream contract and the registry fields in depth. This page covers
where each piece goes in this repository.

## 1. Write the golden

Add a Python function in a `dau_crypt` module that computes what the core
computes for one row. Where a host library implements the function, such as
`hashlib` for a digest, call it, so the golden is the host's result and the
bench compares the HDL with the host directly.

## 2. Write the HDL

Put the SystemVerilog module in `dau_crypt/hdl/<module>.sv`. A streaming
core takes `clk` and `rst`, the `input_*` stream in (`valid`, `ready`, a
64-bit `data` word and `last`), the `output_*` stream out, and the
`status_*` close-out channel. Lint it while you write it:

```bash
verilator --lint-only -Wall dau_crypt/hdl/<module>.sv
```

## 3. Write the bench

Put the cocotb bench in `dau_crypt/tests/<module>_tb.py`. It drives rows
into the core and asserts that every row out equals the golden's result,
under backpressure on both sides and across batches, and that a malformed
row reports its error code. Coverage omits `*_tb.py`, because the benches run
inside the simulator process.

## 4. Declare the core

Add an entry to `dau_crypt/config/dau-crypt/cores.yaml`:

```yaml
my-core:
  _target_: dau_core.cores.CoreDefinition
  name: my-core
  kind: operator
  module: dau_my_core
  source: dau_my_core.sv
  source_package: dau_crypt.hdl
  description: 'What a row in becomes, the rate, and each error code.'
  golden: dau_crypt.my_core:my_golden
  bench: dau_crypt.tests.dau_my_core_tb
  contract_kind: row-stream
  record_words: 2
  ingest:
    rows: 1
    per_cycles: 2
  success_close_out: false
```

Leave out `resources` and `measured_from`. They come from a synthesis run,
and a core without them prices no design until it is measured. Declare every
module parameter under `parameters`, with the bounds the HDL checks at
elaboration.

## 5. Run the bench

`dau_crypt/tests/test_benches.py` runs the bench of each operator core in
the group, at the default parameters and with the sources of the cores it
depends on, so the new core needs no new test to be simulated:

```bash
python -m pytest -v -rs dau_crypt/tests/test_benches.py -k my-core
```

To simulate other parameter values, add a test to the same file that passes
them to the runner. Check that the run reports the core as passed and not
skipped: the file skips when Verilator is missing.

## 6. Check that the group composes

`+dau-crypt=cores` selects the group. Composed with it, the registry lists
the new core under the `dau-crypt` group:

```python
from dau_core.config import load_config
from dau_core.registry import core_group, loaded_cores

load_config(["+dau-crypt=cores"])
print(sorted(name for name in loaded_cores() if core_group(name) == "dau-crypt"))
```

Then add a test to `dau_crypt/tests/test_registry.py` that checks the entry:
its group, its source file, its golden and its bench. Run `make lint`,
`make checks` and `make coverage` before opening the pull request.
