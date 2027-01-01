#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Run against Java classes from "ant dist", without access to a physical card.
set -eu
cd "$(dirname "$0")/.."
: "${JCARDSIM_JAR:?Set JCARDSIM_JAR to the absolute path of jcardsim-3.0.6.0.jar}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export CLASSPATH="$work:bin:$JCARDSIM_JAR"
javac -d "$work" test/Card.java test/Buffers.java test/Leftovers.java
java Buffers
java Leftovers
"${PYTHON:-python3}" -I test/metadata.py

# Simulate a provider without XY support in a temporary, simulator-only copy
# of the preprocessed applet. Do not change any source or CAP build output.
src=src-gen/net/cooperi/pivapplet/PivApplet.java
sed '/if (importXY == null && ecdh != null/i\
            if (importXY == null) CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
' "$src" > "$work/PivApplet.java"
grep -q 'if (importXY == null) CryptoException.throwIt' "$work/PivApplet.java"
javac -d "$work" "$work/PivApplet.java"
"${PYTHON:-python3}" -I test/metadata.py --no-xy
