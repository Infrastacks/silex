# Silex security policy

## Supported versions

We provide security fixes for the active `v2.x` release line (`v2.22.x` and `v2.21.x`).
Use the latest patch for your release line. Earlier versions (including `v2.20.x`, `v2.19.x`, `v2.18.x`, `v2.17.x`, `v2.16.x`, `v2.15.x`, `v2.14.x`, `v1.1.x` and `v1.0.x`) are unsupported. See the [security architecture](docs/SECURITY_ARCHITECTURE.md)
for compiler guarantees and host responsibilities.

## Report a vulnerability

Use [GitHub Private Vulnerability Reporting](https://github.com/Infrastacks/silex/security/advisories/new)
when possible. If it is unavailable, email [security@infrastacks.com](mailto:security@infrastacks.com).
Do not open a public issue. Include the compiler version, target, impact,
commands and a small example. Remove secrets and personal data.

We will acknowledge reports within two business days and provide an initial
triage decision within seven business days. For coordinated disclosure, we
will agree on a publication date with the reporter, prepare a fix or mitigation,
and publish an advisory with affected versions and upgrade instructions.

## Verify a signed release (`v1.0.0` reference example)

The example below verifies the signed `v1.0.0` release assets. For newer `v2.x` tags published by `.github/workflows/release.yml`, substitute the target tag (e.g., `v2.13.0`) and verify the corresponding `SHA256SUMS`, `SHA256SUMS.sig`, and release archive.

The release author is `Murali Raju <murali.raju@appliv.com>`.
The Ed25519 signing key fingerprint is
`SHA256:4CumIxg28usg07kgzVCSUV6xvrqC79aw1Rnb2+6l18M`.
Confirm this fingerprint through an independent trusted channel first.
Author names alone do not authenticate a release.

Use Git with SSH signature support, OpenSSH and curl. Run this in an empty
directory. The commands use anonymous access and a temporary allowed_signers
file. Stop on any error.

```sh
set -eu
git clone https://github.com/Infrastacks/silex.git
cd silex
keys=$(mktemp -d)
trap 'rm -f "$keys/key.pub" "$keys/allowed_signers"; rmdir "$keys"' EXIT
principal=murali.raju@appliv.com
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICmFHq3IeOlxyX6IMT6OdbP8LJRmkLX4q7cTsn36EB8I murali.raju@appliv.com' > "$keys/key.pub"
test "$(ssh-keygen -lf "$keys/key.pub" -E sha256 | awk '{print $2}')" = 'SHA256:4CumIxg28usg07kgzVCSUV6xvrqC79aw1Rnb2+6l18M'
printf '%s %s\n' "$principal" "$(cat "$keys/key.pub")" > "$keys/allowed_signers"
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$keys/allowed_signers" tag -v v1.0.0
git checkout --detach v1.0.0
git rev-parse 'v1.0.0^{commit}' 'v1.0.0^{tree}'

base=https://github.com/Infrastacks/silex/releases/download/v1.0.0
# Keep the verified assets separate from the checkout.
cd ..
mkdir assets
cd assets
for file in RELEASE_EVIDENCE_v1.0.0.md SHA256SUMS; do
    curl -fLsS -O "$base/$file"
    curl -fLsS -O "$base/$file.sig"
    ssh-keygen -Y verify -f "$keys/allowed_signers" -I "$principal" -n file -s "$file.sig" < "$file"
done
curl -fLsS -O "$base/silex-v1.0.0.tar.gz"
shasum -a 256 -c SHA256SUMS
```

Compare the two Git IDs with the commit and tree in the signed evidence.
Check that the archive is listed and passes the checksum check. The detached
signatures use the OpenSSH `file` namespace. Git uses its own `git` namespace.
