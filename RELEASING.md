# Release preparation for v0.8.0

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `h3x` | 0.7.0 | 0.8.0 |

## Dependency order

This release targets dquic 0.9.0 and its published dependency versions:

| Dependency | Required version |
| --- | --- |
| `qbase` | 0.8.0 |
| `qrecovery` | 0.8.0 |

The upstream dependency order is `qtls 0.2.0` → `qbase 0.8.0` →
`qevent 0.8.0` → `qrecovery 0.8.0` → `h3x 0.8.0`.
The dquic resolver crate is now `qdns 0.9.0`, renamed from `qresolve`.
h3x does not directly depend on dquic or either resolver crate.

This release starts a new h3x compatibility series because the public `Role`
type and `StopSending`/`CancelStream` traits now come from qbase/qrecovery 0.8.
Downstream dquic adapters must upgrade to dquic 0.9.0 together with h3x 0.8.
Applications staying on dquic 0.8 can keep `h3x = "0.7"`; that requirement
does not select h3x 0.8.

Manifest versions use Cargo's compatible-version requirements, without `=`.
They allow patch updates within the selected 0.x series. External Genmeta
dependencies come from crates.io; no sibling checkout or Git patch is required.
The transitive `qtls 0.2.0` dependency uses the published `qrustls =0.23.46`
package as its TLS backend.

## Validation and lockfiles

This is release preparation. The upstream versions above are available on
crates.io. `Cargo.lock` is intentionally untracked for this library; generate a
registry lockfile locally and inspect the resolved dependency tree before
validation. Run Cargo from a checkout outside directories containing ancestor
path patches, without local transport overrides.

Run the normal CI checks and publication dry run against the registry dependencies:

```sh
cargo build --locked
cargo test --workspace --all-features --all-targets --locked -- --test-threads=1
cargo +nightly fmt --all -- --check
cargo +nightly clippy --all-targets --all-features --locked -- -Dwarnings
RUSTDOCFLAGS="-D warnings" cargo +nightly doc --no-deps --locked
cargo publish --dry-run --locked --registry crates-io
```

Local package verification with uncommitted release changes requires
`--allow-dirty`; the CI checkout must be clean. Merge and tag only the checked
commit.

## Publication

Planned tag: `v0.8.0`. Release through the repository's GitHub Actions workflow.
Use an annotated tag with the changelog entry as its release notes. Actual
publication and production deployment remain separate from this preparation PR.
