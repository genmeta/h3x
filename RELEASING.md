# Release preparation for v0.11.0

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.10.0 | 0.11.0 |

## Dependency order

The library depends on `dbasis = "1.0.0"` from crates.io. This requirement
allows compatible 1.x updates. Verify that the library builds without a
sibling checkout and that its dependency tree contains no qbase or qtransport.
See the [migration notes](CHANGELOG.md#breaking-changes).

The published dquic 0.12.0 still uses the previous transport interface.
For the standalone ESP-IDF checks, check out [dquic at 9bb331150](https://github.com/genmeta/dquic/commit/9bb331150a808b045c1631c07fc0e26e4a720396)
in `../dquic`. Only the example workspace patches dbasis to that checkout.
Confirm that h3x and dquic share a single dbasis 1.0.0 in the example.

## Validation and lockfiles

The root `Cargo.lock` is intentionally untracked. Generate a registry lockfile
and inspect the resolved dependency tree without local transport overrides.
The separate `examples/espidf/Cargo.lock` is tracked. Update its local h3x
version together with the example's path dependency.

Run the library checks and publication dry run from the repository root.

```sh
cargo generate-lockfile
cargo tree --locked --edges normal
cargo build --locked
cargo +1.89.0 build --workspace --release --locked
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

Run the separate ESP-IDF host checks from the repository root.

```sh
cargo tree --manifest-path examples/espidf/Cargo.toml --features wifi --locked --edges normal -i dbasis
cargo test --manifest-path examples/espidf/Cargo.toml --features wifi --tests --locked
cargo run --manifest-path examples/espidf/Cargo.toml --features echo --example esp-loopback --locked
```

## Publication

The planned tag is `v0.11.0`. Release through the repository's GitHub Actions workflow.
Use an annotated tag with the changelog entry as its release notes. Actual
publication and production deployment remain separate from this preparation PR.
