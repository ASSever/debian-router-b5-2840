#!/bin/sh
set -eu

case "$#:${1-}" in
    1:--install-docker|1:--install-portainer)
        exec /usr/bin/python3 -BI "$(dirname -- "$0")/containers.py" "$1"
        ;;
    *) echo 'Usage: sudo sh router-containers.sh --install-docker | --install-portainer' >&2; exit 2 ;;
esac
