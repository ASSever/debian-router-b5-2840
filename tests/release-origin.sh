#!/bin/sh
# Run from the checkout in a disposable Debian 13 VM, with the original release
# and the pinned GitHub CLI archive in the same directory. Never installs.
set -eu
[ "$#" -eq 2 ]
dir=$(realpath -e -- "$1")
version=$2
archive=router-api-linux-amd64.tar.gz
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp "$dir/upgrade_guard.py" "$dir/$archive" "$dir/$archive".* "$dir/sigstore-public.jsonl" "$dir"/gh_*_linux_amd64.tar.gz "$tmp/"
verify() {
    sh "$dir/install.sh" --offline "$tmp" --fetch-version "$1"
}
reject() {
    status=0
    verify "$1" >"$tmp/result" 2>&1 || status=$?
    [ "$status" = 5 ] && grep -Fq "$2" "$tmp/result" || {
        printf 'Expected refusal: %s (got %s)\n' "$2" "$status" >&2
        exit 1
    }
    printf 'PASS refusal: %s\n' "$2"
}
verify "$version"
printf 'modified' >> "$tmp/upgrade_guard.py"
reject "$version" 'Untrusted recovery worker'
cp "$dir/upgrade_guard.py" "$tmp/"
reject 0.1.0-step999-20000101-0000-r1 'Release version does not match'
mv "$tmp/$archive.bundle.json" "$tmp/original"
reject "$version" 'Missing provenance'
printf '{}\n' > "$tmp/$archive.bundle.json"
reject "$version" 'signature or origin rejected'
mv "$tmp/original" "$tmp/$archive.bundle.json"
printf '%040d\n' 0 > "$tmp/$archive.commit"
reject "$version" 'signature or origin rejected'
cp "$dir/$archive.commit" "$tmp/"
printf '\n' >> "$tmp/sigstore-public.jsonl"
reject "$version" 'Untrusted Sigstore root'
cp "$dir/sigstore-public.jsonl" "$tmp/"
printf 'modified' >> "$tmp/$archive"
reject "$version" 'checksum mismatch'
(cd "$tmp" && sha256sum "$archive" > "$archive.sha256")
reject "$version" 'signature or origin rejected'
for cli in "$tmp"/gh_*_linux_amd64.tar.gz; do printf 'modified' >> "$cli"; done
reject "$version" 'Untrusted provenance verifier'
