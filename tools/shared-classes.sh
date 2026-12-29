#!/bin/sh
# DaemoxCP Mail and DaemoxCP Web have some classes in common: the same text in both, but for the package's name. This writes
# their fingerprints in tests/shared-classes.txt; content.SharedClassesTest refuses a class changed without them, and the
# same file in the two projects says that they are still equal.   sh tools/shared-classes.sh
set -eu
cd "$(dirname "$0")/.."
panel=$(ls src/main/java/org/daemoxcp | head -1)
out=tests/shared-classes.txt
names=$(sed 's/^[0-9a-f]* *//' "$out")
new=$(mktemp)
for n in $names; do
    case $n in *Test) f=tests/org/daemoxcp/$panel/$n.java ;; *) f=src/main/java/org/daemoxcp/$panel/$n.java ;; esac
    sum=$(sed -E 's/daemoxcp([.-])(mail|web)/daemoxcp\1PANEL/g' "$f" | { sha256 -q 2>/dev/null || shasum -a 256 | cut -d' ' -f1; })
    echo "$sum $n" >> "$new"
done
cat "$new" > "$out"
rm -f "$new"
echo "$out: $(wc -l < "$out" | tr -d ' ') classes"
