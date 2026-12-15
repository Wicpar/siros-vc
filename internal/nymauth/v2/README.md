# Native nym_auth v2 verifier

Run `make test-nymv2 build-verifier-nymv2` at the repository root. See the [service configuration](../../../docs/verifier/NYM_AUTH_V2.md) and the [Go API](../../../pkg/nymv2/README.md).

The build uses rustup with the toolchain in this directory and Cargo in locked mode. `build.sh` extracts two public Git commits in an isolated directory under `bin`, applies the patches and stages this crate beside those sources. The paths in `Cargo.toml` refer to that temporary tree. Only Git objects and build outputs are cached. For local interoperability development, `NYMV2_ROOT` can select an existing wallet source kit containing `wallet/proving/siros-nym-v2`.

* [SIROS wallet-core](https://github.com/sirosfoundation/siros-wallet-core/tree/975426e5a8522516a6bcbe7303ec870a5533fecb) supplies the mdoc, OpenID4VP and catalogue checks. `wallet.patch` adapts CBOR, the four experimental pins, assertion-only requests and verification with an externally authorized signer. Only the catalogue's credential feature is enabled. See the [BSD license](LICENSE.wallet).
* [Google Longfellow](https://github.com/google/longfellow-zk/tree/fde2947ad7d3b9a7ea603711da63739faf26ae21) supplies the v2 verifier. `lf.patch` exposes the signature inputs and adds the nym_auth statement to the joint verification path. See the [Apache license](LICENSE.lf).

The Go layer authorizes the signer via the caller's trust policy. Rust checks the approved DER against the presentation and verifies the proof against the original request and session. The adapter checks both compressed and decompressed archive pins. The age-only public vector omits both PRF input and pseudonym. The native API exposes no signing or proving operation.

These patches are local to the experimental verifier. Replace them with upstream revisions once equivalent APIs are available. When updating a revision, review the patch against the new source, update the lockfile in the staged crate, and rerun the wallet interoperability fixtures in both build modes.
