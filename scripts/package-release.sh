#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

target=""
require_sign=false
while (( $# )); do
    case "$1" in
        --target)
            [[ -z "$target" && ${2:-} =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]*$ ]] || exit 2
            target=$2
            shift ;;
        --require-sign) require_sign=true ;;
        *) echo "usage: $0 [--target <triple>] [--require-sign]" >&2; exit 2 ;;
    esac
    shift
done
export COPYFILE_DISABLE=1 SILEX_CACHE_DIR=""
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
if [[ ${GITHUB_REF:-} == refs/tags/* ]]; then
    [[ "$GITHUB_REF" == "refs/tags/v$version" ]] || { echo "tag does not match workspace version" >&2; exit 1; }
    require_sign=true
fi
key=${SILEX_ED25519_KEY:-}
pub=${SILEX_ED25519_PUB:-}
unset SILEX_ED25519_KEY SILEX_ED25519_PUB
if [[ "$require_sign" == true || -n "$key" || -n "$pub" ]]; then
    if [[ ! -s "$key" || ! -s "$pub" ]]; then
        echo "signing requires SILEX_ED25519_KEY and SILEX_ED25519_PUB files" >&2
        exit 1
    fi
fi

unset CARGO_BUILD_TARGET CARGO_ENCODED_RUSTFLAGS
if [[ -z "$target" ]]; then
    target=$(rustc -vV | sed -n 's/^host: //p')
fi
target_dir=${CARGO_TARGET_DIR:-target}
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/home/builder --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$PWD=/silex"
# Cranelift embeds generated ISLE paths as string literals, outside rustc's remapping.
tmp=$(mktemp -d /tmp/silex-release.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
export ISLE_SOURCE_DIR="$tmp/isle"
cargo build --release --locked --offline -p silexc --target "$target" --target-dir "$target_dir"
binary="$target_dir/$target/release/silexc"
if [[ ! -x "$binary" ]]; then
    echo "built compiler not found: $binary" >&2
    exit 1
fi

mkdir -p dist
archive="dist/silexc-${version}-${target}.tar.gz"
python3 - "$binary" "$archive" <<'PY'
import gzip
import hashlib
import io
import pathlib
import sys
import tarfile

binary = pathlib.Path(sys.argv[1])
archive = pathlib.Path(sys.argv[2])
# Never leave a signature for a previous build next to a new archive.
archive.with_name(archive.name + ".sig").unlink(missing_ok=True)
root = pathlib.Path.cwd()
files = {
    "silexc": binary,
    "LICENSE": None,
    "NOTICE": root / "NOTICE",
    "README.md": root / "README.md",
}
license_text = (root / "LICENSE-APACHE").read_bytes() + b"\n" + (root / "LICENSE-MIT").read_bytes()
with archive.open("wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
            for name, path in sorted(files.items()):
                content = license_text if path is None else path.read_bytes()
                info = tarfile.TarInfo(name)
                info.size = len(content)
                info.mode = 0o755 if name == "silexc" else 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = 0
                tar.addfile(info, io.BytesIO(content))

digest = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_name(archive.name + ".sha256").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
PY

if [[ -n "$key" ]]; then
    printf 'release %s\n' "$(cat "$pub")" > "$tmp/allowed_signers"
    ssh-keygen -Y sign -f "$key" -n silex-release < "$archive.sha256" > "$tmp/signature"
    ssh-keygen -Y verify -f "$tmp/allowed_signers" -I release -n silex-release \
        -s "$tmp/signature" < "$archive.sha256"
    mv "$tmp/signature" "$archive.sig"
fi

printf 'Created %s\n' "$archive"
