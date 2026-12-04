#!/bin/bash
# Key ceremony, step 1: generate the root CA key on the root KMS and a
# self-signed root certificate.
#
# Outputs (<out> is the --out prefix): <out>.key (the KMS key URI, mode 0600),
# <out>.csr, <out>.pem. An existing <out>.pem is kept unless --force is given,
# so a rerun never replaces a root by accident; when its key is no longer on
# the KMS the script fails, or regenerates with --regenerate-stale (local-kms).
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: gen_root.sh --out PREFIX --key-label LABEL --csr-profile FILE --cert-profile NAME --hsm-config FILE --ca-config FILE [--force] [--regenerate-stale]
  --out PREFIX         output prefix: PREFIX.key, PREFIX.csr, PREFIX.pem
  --key-label LABEL    label of the key generated on the KMS/HSM
  --csr-profile FILE   hsm-tool CSR profile (subject, key algorithm)
  --cert-profile NAME  profile in --ca-config to issue the root with (ca_constraint.is_ca)
  --hsm-config FILE    xpki token config of the root KMS/HSM
  --ca-config FILE     xpki CA config with the profiles
  --force              regenerate even if PREFIX.pem exists
  --regenerate-stale   regenerate when the key of an existing PREFIX.pem is not on
                       the KMS (local-kms keeps keys in memory)
Environment: HSM_TOOL, XPKI_TOOL override the tool paths (default: PATH, then ./bin).
USAGE
}

die() { printf 'gen_root: %s\n' "$*" >&2; exit 1; }

# key_not_found reports whether the error of `hsm-tool hsm key info` is the
# KMS saying the key does not exist: the key lookup failed ("failed to get
# key on slot N") with the AWS KMS NotFoundException. Every other error,
# including hsm-tool's own "token not found", is not a missing key.
key_not_found() {
    grep -qE '^hsm-tool: error: failed to get key on slot [0-9]+: .*NotFoundException' <<<"$1"
}

OUT=; KEY_LABEL=; CSR_PROFILE=; CERT_PROFILE=; HSM_CONFIG=; CA_CONFIG=; FORCE=NO; REGENERATE_STALE=NO
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out|--key-label|--csr-profile|--cert-profile|--hsm-config|--ca-config)
            [[ $# -ge 2 ]] || die "$1 requires a value"
            case "$1" in
                --out) OUT=$2 ;;
                --key-label) KEY_LABEL=$2 ;;
                --csr-profile) CSR_PROFILE=$2 ;;
                --cert-profile) CERT_PROFILE=$2 ;;
                --hsm-config) HSM_CONFIG=$2 ;;
                --ca-config) CA_CONFIG=$2 ;;
            esac
            shift 2 ;;
        --force) FORCE=YES; shift ;;
        --regenerate-stale) REGENERATE_STALE=YES; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "invalid argument $1: use --help" ;;
    esac
done
for v in OUT KEY_LABEL CSR_PROFILE CERT_PROFILE HSM_CONFIG CA_CONFIG; do
    [[ -n "${!v}" ]] || die "--$(tr '_' '-' <<< "${v,,}") is required"
done
for f in "$CSR_PROFILE" "$HSM_CONFIG" "$CA_CONFIG"; do
    [[ -f "$f" ]] || die "file not found: $f"
done

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
HSM_TOOL=${HSM_TOOL:-$(command -v hsm-tool || echo "$script_dir/../bin/hsm-tool")}
XPKI_TOOL=${XPKI_TOOL:-$(command -v xpki-tool || echo "$script_dir/../bin/xpki-tool")}
[[ -x "$HSM_TOOL" ]] || die "hsm-tool not found: run 'make tools' or set HSM_TOOL"

if [[ -f "$OUT.pem" && "$FORCE" != YES ]]; then
    # An existing certificate is kept only while its key is still on the KMS:
    # local-kms loses its keys when the container is recreated.
    stale=
    key_id=$(sed -n 's/.*;id=\([^;]*\);.*/\1/p' "$OUT.key" 2>/dev/null || true)
    if [[ -z "$key_id" ]]; then
        stale="$OUT.key is missing or holds no key id"
    elif ! out=$("$HSM_TOOL" --cfg "$HSM_CONFIG" hsm key info "$key_id" 2>&1 >/dev/null); then
        # only a key the KMS reports as absent is stale: any other failure
        # (credentials, network, tool, a token filter) must never lead to a
        # new key
        key_not_found "$out" || die "unable to check key $key_id on $HSM_CONFIG: $out"
        stale="key $key_id of $OUT.pem is not on $HSM_CONFIG: $out"
    fi
    if [[ -z "$stale" ]]; then
        echo "gen_root: $OUT.pem exists and its key is on the KMS, keeping it (use --force to regenerate)"
        exit 0
    fi
    [[ "$REGENERATE_STALE" == YES ]] || die "$stale
use --force (make: FORCE=--force) to regenerate"
    echo "gen_root: $stale; regenerating"
fi
mkdir -p -- "$(dirname -- "$OUT")"

echo "gen_root: generating key $KEY_LABEL on $HSM_CONFIG and self-signing with profile $CERT_PROFILE"
"$HSM_TOOL" --cfg "$HSM_CONFIG" csr gen-cert \
    --self-sign \
    --ca-config "$CA_CONFIG" \
    --csr-profile "$CSR_PROFILE" \
    --profile "$CERT_PROFILE" \
    --key-label "$KEY_LABEL" \
    --output "$OUT"

chmod 600 -- "$OUT.key"
echo "gen_root: wrote $OUT.pem, $OUT.csr, $OUT.key (key URI, 0600)"
if [[ -x "$XPKI_TOOL" ]]; then
    "$XPKI_TOOL" cert info "$OUT.pem" | sed -n '1,12p'
fi
