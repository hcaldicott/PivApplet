#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Lint, build and test every profile in build.rb. Needs only Docker. It takes
# the same options as pytest: see test/README.md.
set -eu
cd "$(dirname "$0")/.."
docker build -q -t pivapplet-test - < test/Dockerfile > /dev/null
# Each worker tests one build at a time.
exec docker run --rm --init --network none -v "$PWD:/src:ro" pivapplet-test \
    -n auto --dist loadgroup "$@"
