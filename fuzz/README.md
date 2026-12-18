# Fuzzing

```bash
cd fuzz
cargo +nightly fuzz run -O parsers -- -max_total_time=60
```

The crate is its own workspace and is checked with `cargo clippy --all-targets -- -D warnings` on stable in CI.
