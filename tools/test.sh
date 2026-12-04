#!/usr/bin/env bash
set -euo pipefail
T=$(mktemp -d);trap 'rm -rf "$T"' EXIT
javac -d "$T" app/src/main/java/site/arman/edgelab/Probe.java app/src/main/java/site/arman/edgelab/ProfileLinks.java tools/ProbeTest.java tools/ProfileLinksTest.java
java -ea -cp "$T" site.arman.edgelab.ProbeTest
java -ea -cp "$T" site.arman.edgelab.ProfileLinksTest
