# Experimental Longfellow v2 verification

VC imports [wallet-core’s Go verifier](https://github.com/sirosfoundation/siros-wallet-core/tree/da155b8bcd816f5e371427619350c8b706328fbd/proving/siros-zkp-go-ffi). CI uses its pinned workflow and passes the ready-built bundle to the verifier job. VC checks the revision against `go.mod` and verifies the bundle checksums before linking.

For local builds, point `ZKP_GO_BUNDLE` at the matching core checkout’s `target/go-cabi` directory. The default is `third_party/siros-zkp-go-ffi`. The wallet-core backend needs Go, cgo, a C linker and the matching native bundle.

```sh
export ZKP_GO_BUNDLE=/path/to/siros-wallet-core/target/go-cabi
make test-nymv2 build-verifier-nymv2
# Include Longfellow v1, Vega and BBS in the same verifier
make build-verifier-zknative WITH_NYMV2=1
```

By default, the binary embeds the four LFC3 archives. For external circuits, add `NYMV2_BUNDLE=0` and set `v2: {circuit_dir: /etc/vc/nym-v2}`. Use the files from `$ZKP_GO_BUNDLE/artifacts/longfellow-v2`. Each enabled circuit is pinned and checked before startup.

Merge this example into the verifier configuration. Use your own public URL, PDP and issuer-approved credential metadata. The `nym_auth` scope refers to an mdoc in `common.credential_metadata`. Set the source document type there. For PID credentials use the PID scope and only the appropriate item circuits.

```yaml
verifier:
  public_url: https://rp.example.com
  client_id_scheme: x509_san_dns
  inbound:
    openid4vp:
      response_mode: direct_post.jwt
  nym_auth:
    enable: true
    v2: {}
  trust:
    pdp_url: https://pdp.example/pdp
  preferred_vp_formats:
    zkp_req:
      proof_backend_values:
        - longfellow-libzk-v2-compact-experimental
        - longfellow-libzk-v2-experimental
      system_id_values:
        # Fixed layout, item, fixed age-only and item age-only
        - urn:circuits:sha256:b2cf49f1575fdee4abb06eb03434cd88cb8651f6ad867aaa6a1f815e5b0b9189
        - urn:circuits:sha256:f6a51c4645deec9a7bb732bd73ea5424557aaf9b6efd34cec5c0f1b61b7801ae
        - urn:circuits:sha256:ef7ae2c57e7ef77de1ad0d40ce9187ccaf16dc350999bcfc256ed29a3aaf7968
        - urn:circuits:sha256:17e4c05a89aa516a6979fc51ed55763499dce8ad35b99cb5083d201ca642e570
  presets:
    "Verify age 16+":
      credentials:
        nym_auth:
          format: zkp_req
          source_format: mso_mdoc
          req:
            - fn_id: age_check
              params: {range: "16+"}
    "Verify pseudonym":
      credentials:
        nym_auth:
          format: zkp_req
          source_format: mso_mdoc
          req:
            - fn_id: pseudonym
              return: nym
              params: {config: known-offender-matching-ssc, ver: 1, prf: aes-128}
```

The service checks the session's original offer, the active allowlist, the request's docType and bounds, proof freshness, and the reader's handover. The PDP must authorize the actual signer certificate. Redirects require `direct_post.jwt`. The DC API uses the expected origin recorded for that session. The verifier derives the pseudonym scope from the signed request's `client_id`. An optional `nym_auth.verifier_id` must match that value exactly.

The age-only preset proves the SSC birth-date commitment and emits `age_check: true` without a pseudonym. The other preset returns a base64url pseudonym under `nym`. Both include `circuit_id`, `proof_system` and `proof_time`. Each credential query may request one presentation and at most one age predicate. When a request uses `_req_sets`, the result includes the verified `req_set` index. For OIDC claim mappings, use the DCQL query ID and the flat path `[age_check]` or `[nym]`. Never authorize from a decoded wallet result before proof verification.

To enable [Longfellow v1 or Vega](NYM_AUTH_VERIFICATION.md) alongside v2, retain their `circuits.allow` entries and add their system IDs and backend names to the offer. Use the signed request’s client ID for `verifier_id`. Each presentation selects exactly one enabled backend. A failure ends verification. The older `validate: nym_auth` preset grammar applies to v1 requests. Wallet-core checks the 0.7 query directly.

Item proofs depend on conforming issuer layout and uniqueness. Independent validation remains open for all v2 circuits.
