#!/usr/bin/env bash
set -euo pipefail
T=$(mktemp -d);trap 'rm -rf "$T"' EXIT
javac -d "$T" app/src/main/java/site/arman/edgelab/Probe.java tools/ProbeTest.java
java -ea -cp "$T" site.arman.edgelab.ProbeTest
