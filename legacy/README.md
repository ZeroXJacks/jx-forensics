# legacy: the Python reference implementation

`jx_forensics.py` is the first implementation of the recovery core, written before
the Rust port and kept for one reason: **parity**. Two independent
implementations of the same on-disk decode, run against the same image, either
agree or one of them has a bug.

It is not part of the product. The Rust crate is the engine; this is the
oracle.

## Parity check

```sh
# Python
python3 legacy/jx_forensics.py /tmp/fixture.img --json /tmp/py.json

# Rust
./target/release/jx-forensics scan /tmp/fixture.img --jsonl /tmp/rs.jsonl

# compare the contract fields
python3 legacy/parity.py /tmp/py.json /tmp/rs.jsonl
```

`parity.py` compares every contract field except `sha256` and `extracted`
(those depend on whether extraction ran). On the reference images the two
implementations agree on every field: record numbers, names, paths, sizes,
runlists, cluster-reuse counts, verdicts, confidence and notes.

## Why it is worth keeping

The Rust port was written against the Python behaviour, including the awkward
cases: a parent record that is deleted but intact (path recoverable, sequence
one higher) versus one that was reused (path lost, printed as `<?N>\name`).
Those rules are easier to read in 600 lines of Python than in the Rust, and
they are the part of the engine that is easiest to get subtly wrong.

`verify.py` is the fixture checker: it compares extracted files against the
originals by SHA-256, which is how the "10 of 11 byte-exact" claim is measured.
