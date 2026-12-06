#!/bin/sh
set -eu
./adacrypt selftest
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
./adacrypt keygen "$d/key.amk"
./adacrypt keygen "$d/wrong.amk"
test "$(wc -c < "$d/key.amk")" -eq 64
printf 'AdaCrypt test\000\377\n' > "$d/input"
./adacrypt encrypt "$d/key.amk" "$d/input" "$d/cipher"
./adacrypt decrypt "$d/key.amk" "$d/cipher" "$d/output"
cmp "$d/input" "$d/output"
if ./adacrypt decrypt "$d/wrong.amk" "$d/cipher" "$d/bad"; then exit 1; fi
test ! -e "$d/bad"
cp "$d/cipher" "$d/tampered"
printf X | dd of="$d/tampered" bs=1 seek=8 conv=notrunc 2>/dev/null
# Guarantee a modification even if the salt already started with X.
if cmp -s "$d/cipher" "$d/tampered"; then
    printf Y | dd of="$d/tampered" bs=1 seek=8 conv=notrunc 2>/dev/null
fi
if ./adacrypt decrypt "$d/key.amk" "$d/tampered" "$d/bad"; then exit 1; fi
test ! -e "$d/bad"
: > "$d/empty"
./adacrypt encrypt "$d/key.amk" "$d/empty" "$d/empty.adc"
./adacrypt decrypt "$d/key.amk" "$d/empty.adc" "$d/empty.out"
cmp "$d/empty" "$d/empty.out"
if ./adacrypt encrypt "$d/key.amk" "$d/input" "$d/cipher"; then exit 1; fi
echo 'PASS'
