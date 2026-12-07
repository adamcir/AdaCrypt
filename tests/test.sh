#!/bin/sh
set -eu
./adacrypt selftest
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
export HOME="$d"
./adacrypt keygen test
./adacrypt keygen wrong
./adacrypt token init test "$d/token"
./adacrypt token init wrong "$d/wrong"
for k in K1.lsk K2.psk K4.uk; do
    test "$(wc -c < "$HOME/.adacrypt/keys/test/$k")" -eq 64
done
test "$(wc -c < "$d/token")" -eq 512
printf 'AdaCrypt test\000\377\n' > "$d/input"
./adacrypt encrypt test "$d/input" "$d/cipher" "$d/token"
./adacrypt decrypt test "$d/cipher" "$d/output" "$d/token"
cmp "$d/input" "$d/output"
test "$(wc -c < "$d/cipher")" -eq "$(( $(wc -c < "$d/input") + 104 ))"
if ./adacrypt decrypt test "$d/cipher" "$d/bad" "$d/wrong"; then exit 1; fi
if ./adacrypt decrypt wrong "$d/cipher" "$d/bad" "$d/wrong"; then exit 1; fi
test ! -e "$d/bad"
cp "$d/cipher" "$d/tampered"
printf X | dd of="$d/tampered" bs=1 seek=8 conv=notrunc 2>/dev/null
if cmp -s "$d/cipher" "$d/tampered"; then
    printf Y | dd of="$d/tampered" bs=1 seek=8 conv=notrunc 2>/dev/null
fi
if ./adacrypt decrypt test "$d/tampered" "$d/bad" "$d/token"; then exit 1; fi
cp "$d/token" "$d/badtoken"
printf X | dd of="$d/badtoken" bs=1 seek=0 conv=notrunc 2>/dev/null
if ./adacrypt decrypt test "$d/cipher" "$d/bad" "$d/badtoken"; then exit 1; fi
test ! -e "$d/bad"
: > "$d/empty"
./adacrypt encrypt test "$d/empty" "$d/empty.adc" "$d/token"
printf '%s\n' "$d/token" | ./adacrypt decrypt test "$d/empty.adc" "$d/empty.out"
cmp "$d/empty" "$d/empty.out"
if ./adacrypt encrypt test "$d/input" "$d/cipher" "$d/token"; then exit 1; fi
if ./adacrypt keygen test; then exit 1; fi
if ./adacrypt token init test "$d/token"; then exit 1; fi
echo PASS
