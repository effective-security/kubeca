# kubeca v0.10 release notes

v0.10 moves kubeca to xpki v2 (`github.com/effective-security/xpki/v2`
v2.0.328). The API, the chart, the flags, the CA and token configuration
formats and the issued certificates do not change. What changed and why is
in [xpki-2.0-conformance.md](xpki-2.0-conformance.md).

Validation (2026-12-02): `make test RACE=true` with the envtest binaries,
`make lint` (0 issues, no vulnerabilities), the key ceremony with the v2
`hsm-tool` and `xpki-tool` against the local-kms emulators, and the
minikube end-to-end test (`make minikube-images minikube-deploy
minikube-test`: operator issuance, renewal with key rotation, the injected
Pod, the admission policy, the CSR signer and the init container). No run
against a real KMS or a managed cluster; validate on a dev cluster before
rolling out.

## Changes

- **xpki v2.** Every import is `xpki/v2`. The xpki packages keep their
  logger namespace `github.com/effective-security/xpki`, so log levels set
  for them still apply.
- **Signing under a context.** The CSR signer, the Certificate controller
  and the webhook serving certificate sign with the reconcile (or command)
  context, which reaches the KMS request or the PKCS#11 session wait. A
  signature cut short by a manager shutdown is a transient error: the
  object is retried by the next leader, never marked `Failed`.
- **Start-up.** `cmd/kubeca` creates the signal context before it loads
  the Authority, so an interrupt while the KMS keys are loaded ends the
  start-up. `controller.LoadAuthority` takes a `context.Context` first.
- **Tools.** `make tools` installs `hsm-tool` and `xpki-tool` from xpki v2.
  The ceremony scripts use the `csr` commands, whose flags did not change.

- **minikube end-to-end test.** The renewal check of `e2e-api-tls` failed
  intermittently with no message at the end of the output. The `e2e-5m`
  certificate starts at its backdated `NotBefore`, so with `renewBefore:
  2m` the controller renews it 1 to 2 minutes after issuance and then about
  every minute. That is about as long as the kubelet takes to update a
  Secret volume, so certmonitor stayed one certificate behind the Secret,
  and the test, which wanted the Secret's current serial, gave up after
  150 s. It now accepts any certificate the Secret has held during the
  wait (`wait_monitor`, with the previous serial excluded after a
  renewal). The same race failed the `e2e-worker` check, which runs after
  the renewal wait, when the worker's `e2e-5m` certificate already renews
  about every minute; it uses the same check with 150 s. A failing step
  now prints `FAIL: <line>: <command>` last, after the logs the helpers
  print. The controller's behaviour did not change.
- **Local ceremony after an emulator restart.** local-kms keeps keys in
  memory, but `make kubeca-ceremony-local` kept every existing `.pem`, so
  after a container recreate kubeca was deployed with key URIs the
  emulator no longer had and crash-looped (`NotFoundException` in its
  log), while `make minikube-deploy` showed only helm's timeout.
  `gen_root.sh` and `gen_ca.sh` now keep an existing `.pem` only while
  `hsm-tool hsm key info` finds its key (and, for G1, it chains to the
  root; `gen_ca.sh` now requires `xpki-tool` for that check instead of
  skipping it). A key the KMS reports as missing (the key lookup fails
  with `NotFoundException`) fails the script, or regenerates the output
  with `--regenerate-stale`, which only the local targets pass; any other
  error (credentials, network, hsm-tool's `token not found`) fails without
  regenerating, so the AWS targets never replace a root on their own.
  `minikube_images.sh` fails with the `minikube status` output when the
  cluster is not running
  (`minikube image load` then exits 0 without loading) and checks every
  image after the load. `minikube_deploy.sh` installs without `--wait`,
  restarts the Deployment (Pods crash-looping on a previous certs Secret
  are replaced) and prints the Pods and the kubeca log when helm, the
  restart or the rollout fails.

## What deployments must do

Nothing for the running CA: the key URIs written by a v1 ceremony load
unchanged and no IAM permission is added.

Ceremony operators on AWS: the IAM principal of `make kubeca-root-aws` and
`make kubeca-g1-aws` needs `kms:DescribeKey` on the keys it checks and signs
with (a rerun now checks the key of an existing `.pem`); the full list is in
`Documentation/key-ceremony.md`, "Production ceremony".

Operators who run `hsm-tool` by hand with the v2 binary: the key commands
moved under `hsm key` (`hsm-tool hsm key list`), and `hsm key list` shows
keys in every state only with `--state all`.

## Code

- `controller.LoadAuthority(ctx, caCfgPath, hsmCfgPath)`: the signature
  gained `ctx`; it is the only exported API change.
