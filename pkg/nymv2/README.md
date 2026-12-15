# nymv2

For the SIROS service, follow the [verifier configuration](../../docs/verifier/NYM_AUTH_V2.md). The service builds the trusted request, calls the issuer PDP, and publishes verified claims. The Go package is useful when integrating another service.

```go
v, err := nymv2.NewBundled()
if err != nil {
    return err
}
result, err := v.Verify(ctx, session, rawVPToken)
if err != nil {
    return err
}
```

Construct a verifier once. Use `nymv2.New(nymv2.Directory(path))` to read external archives or supply a loader.

```go
v, err := nymv2.New(func(ctx context.Context, c nymv2.Circuit) ([]byte, error) {
    return assets.Read(ctx, c.File)
})
```

`c.File` names a compressed LFA2 archive containing the two LFC3 circuits. The loader receives only a local descriptor. Pin checks run before bytes enter the cache. Use `v.Preload(ctx, nymv2.ItemAge)` at startup to detect missing archives early. Hashes, accepted lengths and backend names come from `Lookup`.

## Trusted inputs

```go
session := nymv2.Request{
    Query: originalCredentialQuery, ClientMetadata: offeredClientMetadata,
    Transcript: sessionTranscriptCBOR, VerifierID: authenticatedClientID,
    Now: time.Now(), Skew: time.Minute, MaxAge: 5 * time.Minute,
    Trust: func(ctx context.Context, der []byte) error {
        return authorizeSigner(ctx, requestedDocType, der)
    },
}
```

The example durations are policy choices. Use whole seconds. The caller supplies the original single DCQL credential query, full client metadata, the untagged OpenID4VP SessionTranscript and the full `x509_san_dns:` client ID. The caller handles encryption, replay prevention and authorization of the exact signer DER for this request, including its validity. The [service adapter](../../internal/verifier/apiv1/circuit_zk_v2.go) provides the concrete PDP integration. Never approve a certificate solely because the wallet sent it.

Pass the original JSON `vp_token` object. One presentation is supported per query. Check the error before consuming the result. `Pseudonyms` maps requested handles to verified bytes. `Satisfied` contains `age_check` only when the chosen option proved the requested bounds. That name is reserved. With `_req_sets`, `ReqSet` identifies the approved zero-based alternative. Age-only presentations have an empty result map on the wire. `age_check` is a local verified assertion.

## Build and tests

Use `make test-nymv2` from the SIROS VC root. The Makefile builds the [pinned verifier](../../internal/nymauth/v2/README.md) and enables cgo. Add `NYMV2_BUNDLE=0` for external files. Applications built directly with Go need the staged static library in `bin`, `-tags nymv2` and optionally `nymv2bundle`. A build without native support returns `ErrUnavailable`.

The testdata JSON files contain real WebCrypto and Wasm presentations generated from public test credentials. They contain public request values, signer certificates and expected results. Tests pin those specific fixture certificates and reconstruct the transcript using the Go implementation. The wallet source's `interop/wallet.mjs` generates fresh presentations. No production trust decision is inferred from these tests.
