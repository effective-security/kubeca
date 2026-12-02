# xpki v2.0 conformance

How `github.com/effective-security/xpki/v2` (release notes:
`xpki/Documentation/RELEASE_NOTES_2.0.md`) affects this module and what was
changed on 2026-12-02 to adopt it. `go.mod` pins `xpki/v2 v2.0.328`. The
v1.0 rules for profiles, CSR names and validity are unchanged and stay in
[xpki-1.0-conformance.md](xpki-1.0-conformance.md).

## What was verified

| Check                                                            | Result                                                                                                                                                       |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `go build ./...`, `go vet ./...`                                 | Pass after the import rewrite and the `ctx` arguments below.                                                                                                 |
| `make test RACE=true` with the envtest binaries                  | Pass, including `TestCRDs` and `TestManager` under envtest.                                                                                                  |
| `make lint` (fmt, vet, govulncheck, golangci-lint)               | 0 issues, no vulnerabilities.                                                                                                                                |
| `internal/signerr` substrings                                    | Every entry of `permanentMessages` and `is earlier than allowed` still occurs in the non-test sources of `xpki/v2` `authority` and `csr`.                       |
| Key ceremony (`make kubeca-ceremony-local`) with v2 `hsm-tool`   | Root on kms1 and G1 on kms2 (local-kms 3.11.7) generated, signed and validated with v2 `hsm-tool` and `xpki-tool`; the `csr create/gen-cert/sign` flags are unchanged. |
| `make minikube-images minikube-deploy minikube-test`             | PASS on minikube (k8s 1.37) with the v2 ceremony output: operator issuance, renewal with key rotation, the injected Pod, the admission policy, the CSR signer and the init container. |
| Against a real KMS or a managed cluster                          | Not run.                                                                                                                                                     |

## Changes made

- Every xpki import is `github.com/effective-security/xpki/v2/...`;
  `go.mod` requires `xpki/v2 v2.0.328` and no longer `xpki` v1.
- The signing path takes the caller's context (xpki roadmap item 1):
  - `controller.LoadAuthority(ctx, caCfg, hsmCfg)` passes it to
    `authority.NewAuthority`; `cmd/kubeca` creates the signal context
    before loading the Authority, so an interrupt during start-up ends it.
  - The CSR signer (`internal/controller`), the Certificate controller
    (`issue(ctx, …)` in `internal/operator/certificate`) and the webhook
    serving certificate call `Issuer.Sign(ctx, …)` with the reconcile or
    command context. A signature cut short by that context (manager
    shutdown) returns an error that `signerr.IsPermanent` classifies as
    transient, so the object is retried by the next leader and not marked
    failed.
  - `internal/certinit` calls `CreateRequestAndExportKey(ctx, …)`.
  - `internal/testauthority` builds the Authority with `t.Context()`.
- `make tools` installs `hsm-tool` and `xpki-tool` from
  `github.com/effective-security/xpki/v2/cmd/...`.

## Release-note items and their effect on kubeca

| xpki v2 item                                                                 | kubeca use                                                                               | Effect                                                                                                                                                   |
| ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Module path `xpki/v2`; the `xlog` namespace stays `github.com/effective-security/xpki` | All imports.                                                                             | Imports rewritten. Log level configuration of xpki packages does not change.                                                                             |
| `authority`: `NewAuthority`, `Issuer.Sign` take `ctx`                        | `LoadAuthority`, the CSR signer, the Certificate controller, the webhook.                 | See "Changes made".                                                                                                                                      |
| `csr`: `CreateRequestAndExportKey` takes `ctx`; `SetSAN` removed; `KeyRequest.Validate` rejects an ECDSA encryption purpose | `kubecertinit` (ECDSA P-256, `csr.SigningKey`); `SetSAN` was not used.                  | `ctx` added. The CSR profiles in `etc/csr_profile` set no purpose, so the ceremony is not affected.                                                      |
| `cryptoprov`: `KeyManager`/`KeyGenerator` contract, listings, `ErrKeyNotFound` | Only `cryptoprov.Load`, `Register` and keys resolved by URI through `authority`.          | No change: kubeca neither lists, generates nor destroys keys.                                                                                            |
| `awskmscrypto`: label search through the alias, `ListAliases`, `TagSearch`   | Keys are loaded by the key URI (key id) that the ceremony writes.                         | No change, no new IAM permission for the running CA. The ceremony already created the alias in v1.                                                       |
| `gcpkmscrypto`: `Label`/`Tags`/`Meta` split, versioned `ID`                  | Registered, not configured in the chart.                                                  | None.                                                                                                                                                    |
| `crypto11`: `GenerateKey`, `PKCS11Object.Handle()`, explicit RSA usages      | Registered (`SoftHSM`, `PKCS11` alias), keys loaded by URI.                               | None for kubeca. One major version per process: see below.                                                                                               |
| Signing keys are `cryptoprov.ContextSigner`; a plain `Sign` has no deadline  | `Issuer.Sign(ctx, …)` signs through the context.                                         | The reconcile context reaches the KMS request. controller-runtime sets no per-reconcile timeout, so a stalled KMS is still bounded by the SDK retries.    |
| `hsm-tool`: key commands under `hsm key`                                     | The scripts use `csr create`, `csr gen-cert`, `csr sign` only.                            | None. Operators who run `hsm-tool hsm list` by hand insert `key`.                                                                                        |
| `certutil.VerifyOCSPResponder`, `jwt`, `dpop`, `dataprotection`              | Not used.                                                                                 | None.                                                                                                                                                    |

## One xpki major version per binary

xpki v1 and v2 keep separate `crypto11` module registries. `porto` (only
`pkg/tlsconfig`, in `cmd/certmonitor`) still requires `xpki` v1, but
`tlsconfig` imports no xpki package: `go list -deps` of `cmd/kubeca`,
`cmd/kubecertinit` and `cmd/certmonitor` shows only `xpki/v2` packages (and
none in `certmonitor`). A future porto import that pulls xpki v1 into
`cmd/kubeca` must wait for the porto release built on xpki v2.
