#!/bin/sh
set -eu
export LC_ALL=C

if [ "$#" -ne 1 ]; then
    echo 'Usage: sh scripts/package.sh MAJOR.MINOR.PATCH' >&2
    exit 2
fi

version=$1
if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-step[0-9]{2,3}-[0-9]{8}-[0-9]{4}-r[0-9]+|-rc\.[1-9][0-9]{0,8})?$'; then
    echo 'Version must be MAJOR.MINOR.PATCH with an optional step or RC suffix.' >&2
    exit 2
fi

for tool in go tar gzip sha256sum mktemp sort; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Required tool is missing: %s\n' "$tool" >&2
        exit 3
    fi
done

repo=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
output_dir=$repo/dist
ui_dist=$repo/frontend/dist
package=debian-router-b5-2840-$version
if [ -e "$output_dir/$version" ]; then
    printf 'Package already exists: %s\n' "$output_dir/$version" >&2
    exit 4
fi

for asset in index.html assets/app.js assets/app.css; do
    if [ ! -f "$ui_dist/$asset" ] || [ -L "$ui_dist/$asset" ]; then
        printf 'Required UI build output is missing or invalid: %s\n' "$ui_dist/$asset" >&2
        echo 'Build the frontend before packaging with: cd frontend && npm ci && npm run build' >&2
        exit 5
    fi
done

mkdir -p "$output_dir"
stage=$(mktemp -d "$output_dir/.package.XXXXXXXX")
trap 'rm -r -- "$stage"' EXIT HUP INT TERM
mkdir "$stage/$package"
printf '%s\n' "$version" > "$stage/$package/VERSION"
printf '%s\n' roles-v1 > "$stage/$package/ROLES_SUPPORT"
printf '%s\n' 'pppd' > "$stage/$package/PPPOE_SUPPORT"
printf '%s\n' 'dnsmasq-base nftables' > "$stage/$package/LAN_SUPPORT"
printf '%s\n' '1.14.4' '699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968' \
    > "$stage/$package/SING_BOX_SUPPORT"
printf '%s\n' 'profile-v1' > "$stage/$package/PROXY_ROUTING_SUPPORT"
install -m 0755 "$repo/system/zapret-alt11.sh" "$repo/system/zapret-nft.sh" "$repo/system/zapret-config.sh" "$stage/$package/"
install -m 0644 "$repo/system/debian-router-zapret.service" "$stage/$package/"
install -m 0644 "$repo/system/debian-router-metrics.service" "$stage/$package/"
install -m 0644 "$repo/system/debian-router-monitor.service" "$stage/$package/"
install -m 0644 "$repo/system/debian-router-failover.service" "$stage/$package/"
install -m 0644 "$repo/system/debian-router-recovery.service" "$stage/$package/"
install -m 0644 "$repo/system/debian-router-mqtt.service" "$stage/$package/"
install -m 0644 "$repo/system/debian-router-ddns.service" "$stage/$package/"
install -m 0755 "$repo/scripts/router-containers.sh" "$stage/$package/"
install -m 0644 "$repo/scripts/containers.py" "$stage/$package/"
install -m 0644 "$repo/scripts/management_guard.py" "$stage/$package/"
mkdir -p "$stage/$package/web/assets"
install -m 0644 "$ui_dist/index.html" "$stage/$package/web/index.html"
install -m 0644 "$ui_dist/assets/app.js" "$stage/$package/web/assets/app.js"
install -m 0644 "$ui_dist/assets/app.css" "$stage/$package/web/assets/app.css"

(cd "$repo/backend" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags=-buildid= \
    -o "$stage/$package/router-api" ./cmd/router-api)
(cd "$repo/backend" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags=-buildid= \
    -o "$stage/$package/router-agent" ./cmd/router-agent)
(cd "$repo/backend" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags=-buildid= \
    -o "$stage/$package/router-monitor" ./cmd/router-monitor)
(cd "$repo/backend" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags=-buildid= \
    -o "$stage/$package/router-failover" ./cmd/router-failover)
(cd "$repo/backend" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags=-buildid= \
    -o "$stage/$package/router-recovery" ./cmd/router-recovery)
(cd "$repo/backend" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags=-buildid= \
    -o "$stage/$package/router-mqtt" ./cmd/router-mqtt)
(cd "$repo/backend" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags=-buildid= \
    -o "$stage/$package/router-ddns" ./cmd/router-ddns)
(cd "$repo/backend" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags=-buildid= \
    -o "$stage/$package/router-rs232" ./cmd/router-rs232)

tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
    -C "$stage" -cf "$stage/$package.tar" "$package"
gzip -n "$stage/$package.tar"
expected_listing=$(printf '%s\n' "$package/" "$package/VERSION" "$package/ROLES_SUPPORT" "$package/PPPOE_SUPPORT" "$package/LAN_SUPPORT" \
    "$package/SING_BOX_SUPPORT" "$package/PROXY_ROUTING_SUPPORT" "$package/router-api" \
    "$package/zapret-alt11.sh" "$package/zapret-nft.sh" "$package/zapret-config.sh" "$package/debian-router-zapret.service" \
    "$package/router-agent" "$package/router-monitor" "$package/debian-router-monitor.service" \
    "$package/router-failover" "$package/debian-router-failover.service" \
    "$package/router-recovery" "$package/debian-router-recovery.service" \
    "$package/router-mqtt" "$package/debian-router-mqtt.service" \
    "$package/router-ddns" "$package/debian-router-ddns.service" \
    "$package/router-rs232" \
    "$package/router-containers.sh" "$package/containers.py" "$package/debian-router-metrics.service" "$package/management_guard.py" \
    "$package/web/" "$package/web/assets/" "$package/web/assets/app.css" \
    "$package/web/assets/app.js" "$package/web/index.html" | sort)
if [ "$(tar -tzf "$stage/$package.tar.gz" | sort)" != "$expected_listing" ]; then
    echo 'Release package contains unexpected files.' >&2
    exit 6
fi
(cd "$stage" && sha256sum "$package.tar.gz" > "$package.tar.gz.sha256")
rm -r -- "$stage/$package"
mv -T -- "$stage" "$output_dir/$version"
trap - EXIT HUP INT TERM
printf 'Package: %s\n' "$output_dir/$version/$package.tar.gz"
printf 'SHA-256: %s\n' "$output_dir/$version/$package.tar.gz.sha256"
