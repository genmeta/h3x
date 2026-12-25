# Release preparation for v0.10.0

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.9.0 | 0.10.0 |

## Dependency order

This release targets dquic 0.12.0 and uses the following published dependencies.

| Dependency | Required version |
| --- | --- |
| `qbase` | 0.11.0 |
| `qtransport` | 0.6.0 |

Only the standalone ESP-IDF example depends directly on dquic and qtls 0.4.0.
Confirm that dquic and h3x resolve to a single version of each crate above.

h3x re-exports `Transport` and `Role` from qtransport 0.6. Upgrade h3x and
dquic together and pass the native `ArcConnection` and HTTPS authority to
`H3Connection::new`. See the [migration notes](CHANGELOG.md#breaking-changes).
Applications staying on dquic 0.10 can keep `h3x = "0.9"`.

Manifest versions use Cargo's compatible-version requirements, without `=`.
They allow patch updates within the selected 0.x series. External Genmeta
dependencies come from crates.io without a sibling checkout or Git patch.

## Validation and lockfiles

The root `Cargo.lock` is intentionally untracked. Generate a registry lockfile
and inspect the resolved dependency tree without local transport overrides.
The separate `examples/espidf/Cargo.lock` is tracked. Update its local h3x
version together with the example's path dependency.

Run the CI checks and publication dry run against the registry dependencies.

```sh
cargo generate-lockfile
cargo tree --locked --edges normal
cargo tree --manifest-path examples/espidf/Cargo.toml --features wifi --locked --edges normal
cargo build --locked
cargo +1.89.0 build --workspace --release --locked
cargo test --workspace --all-features --all-targets --locked
cargo test --doc --locked
cargo test --manifest-path examples/espidf/Cargo.toml --features wifi --tests --locked
cargo run --manifest-path examples/espidf/Cargo.toml --features echo --example esp-loopback --locked
cargo +nightly fmt --all -- --check
cargo +nightly clippy --all-targets --all-features --locked -- -Dwarnings
RUSTDOCFLAGS="-D warnings" cargo +nightly doc --no-deps --locked
cargo publish --dry-run --locked --registry crates-io
```

Local package verification with uncommitted release changes requires
`--allow-dirty`; the CI checkout must be clean. Merge and tag only the checked
commit.

## Publication

The planned tag is `v0.10.0`. Release through the repository's GitHub Actions workflow.
Use an annotated tag with the changelog entry as its release notes. Actual
publication and production deployment remain separate from this preparation PR.
