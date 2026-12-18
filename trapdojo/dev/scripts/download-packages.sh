#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: sh dev/scripts/download-packages.sh OUTPUT_DIRECTORY" >&2
    exit 2
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
python3 -m pip download --only-binary=:all: \
    -r "$script_dir/../requirements-test.txt" --dest "$1"
