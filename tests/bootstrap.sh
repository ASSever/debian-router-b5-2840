#!/bin/sh
# Run from the checkout root with a POSIX shell.
set -eu
sh -n install.sh
sh -n scripts/package.sh
sh -n system/zapret-alt11.sh
sh -n system/zapret-config.sh
sh -n system/zapret-nft.sh
sh -n tests/network-rollback-fixture.sh
sh install.sh --help | grep -F 'Usage: sh install.sh' >/dev/null
expect_exit() {
    expected=$1
    shift
    actual=0
    "$@" >/dev/null 2>&1 || actual=$?
    if [ "$actual" -ne "$expected" ]; then
        printf 'Expected exit %s, got %s: %s\n' "$expected" "$actual" "$*" >&2
        exit 1
    fi
}
expect_exit 2 sh install.sh --invalid
expect_exit 2 sh install.sh --fetch-version 0.1.0-step1000-20261219-1200-r109
for invalid in 1.0.0-rc.0 1.0.0-rc.01 1.00.0 1.0.0-rc 1.0.0+test v1.0.0 1.0.0/; do
    expect_exit 2 sh install.sh --fetch-version "$invalid"
done
expect_exit 2 sh install.sh --check extra
expect_exit 2 sh install.sh --uninstall extra
expect_exit 2 sh install.sh --fetch-version ../invalid
expect_exit 2 sh install.sh --install-version ../invalid
expect_exit 2 sh tests/network-rollback-fixture.sh
expect_exit 2 sh tests/network-rollback-fixture.sh arm 1
expect_exit 2 sh tests/network-rollback-fixture.sh verify ../escape

if [ "$(uname -s)" = Linux ] && [ -r /etc/os-release ]; then
    . /etc/os-release
fi
arch=$(dpkg --print-architecture 2>/dev/null || echo unknown)
if [ "${ID-}/${VERSION_ID-}/$arch" = debian/13/amd64 ]; then
    report=$(sh install.sh --check)
    for marker in '[Platform]' '[Storage]' '[Interfaces]' '[SSH management path]' \
        '[Services]' '[Package candidates (local APT cache)]' '[Time]' 'Stage 01 inventory finished.'; do
        printf '%s\n' "$report" | grep -F -- "$marker" >/dev/null
    done
    expect_exit 4 sh install.sh
    expect_exit 4 sh install.sh --uninstall
else
    expect_exit 3 sh install.sh
    expect_exit 3 sh install.sh --uninstall
fi
echo 'Bootstrap checks passed.'
