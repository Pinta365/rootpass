# Fuzzing

```bash
cd fuzz
cargo +nightly fuzz run -O parsers -- -max_total_time=60
```

The crate is its own workspace and is checked with `cargo clippy --all-targets -- -D warnings` on stable in CI.

`.github/workflows/fuzz.yml` runs every target for ten minutes each night (and on demand, with the time as input),
keeps the minimized corpus in the Actions cache, and uploads any crashing input as the artifact
`fuzz-artifacts-<target>`. A crash becomes a regression vector or test before it is fixed (AGENTS.md rule 6).
