# Release preparation for v0.12.0

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.11.0 | 0.12.0 |

## Dependency order

Build with Rust 1.100.0 or newer. The library uses `dbasis = "2.0.*"` from
crates.io. Verify that its normal dependency tree contains one dbasis 2.0
and no dquic, qbase or qtransport. The library can ship independently of
dquic. See the [migration notes](CHANGELOG.md#breaking-changes).

## Validation and lockfiles

The root `Cargo.lock` is intentionally untracked. Generate a registry lockfile
and inspect the resolved dependency tree without local transport overrides.
The standalone `examples/espidf` workspace tracks its own `Cargo.lock`.
It pairs local h3x 0.12 with dquic 0.14.0 and qtls 0.5.1 from crates.io.

Run the library checks and publication dry run from the repository root.

```sh
cargo generate-lockfile
cargo tree --locked --edges normal
cargo build --locked
cargo +1.100.0 build --workspace --release --locked
cargo test --workspace --all-features --all-targets --locked
cargo test --doc --locked
cargo +nightly fmt --all -- --check
cargo +nightly clippy --all-targets --all-features --locked -- -Dwarnings
RUSTDOCFLAGS="-D warnings" cargo +nightly doc --no-deps --locked
cargo publish --dry-run --locked --registry crates-io
```

For local package verification with uncommitted changes, add `--allow-dirty`
to the dry run. The CI checkout must be clean. Merge and tag only the checked
commit.

Check that the ESP-IDF example shares a single dbasis 2.0 with h3x.
Compile the host targets from the repository root without a device or DoH3.

```sh
cargo tree --manifest-path examples/espidf/Cargo.toml --features wifi --locked --edges normal -i dbasis
cargo check --manifest-path examples/espidf/Cargo.toml --features echo,lamp-client --locked --tests --example esp-loopback --bin lamp-client
```

## Publication

The planned tag is `v0.12.0`. Release through the repository's GitHub Actions workflow.
Use an annotated tag with the changelog entry as its release notes. Actual
publication and production deployment remain separate from this preparation PR.
