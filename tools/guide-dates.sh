#!/bin/sh
# When each guide was written and when its words last changed: the line "Written: ... · Last changed: ..." near its top.
# The date is never typed by hand: a guide whose words are not those kept in tests/guide-dates.txt takes today's date, in its
# own language. GuideDatesTest fails when a guide was changed and this was not run.
#
#     sh tools/guide-dates.sh
#
# tests/guide-dates.txt has a line for each guide: SHA-256 of its words without the dates' line, written, last changed, file.
# Created by Pietro Giuseppe D'Amico.
set -eu
cd "$(dirname "$0")/.."
kept=tests/guide-dates.txt
today=$(date +%Y-%m-%d)
work=$(mktemp -d "${TMPDIR:-/tmp}/guide-dates.XXXXXX")
trap 'rm -r "$work"' EXIT

in_words() { # date, 1 in an Italian guide and 0 in an English one: "25 December 2026", "1° dicembre 2026"
    echo "$1" | awk -F- -v it="$2" '{
        split(it ? "gennaio febbraio marzo aprile maggio giugno luglio agosto settembre ottobre novembre dicembre" \
                 : "January February March April May June July August September October November December", month, " ")
        print ($3 + 0) (it && $3 + 0 == 1 ? "°" : "") " " month[$2 + 0] " " $1 }'
}

while read -r words written changed file; do
    case "$file" in
        *.it.md) it=1 written_word=Scritta changed_word='Ultima modifica' ;;
        *) it=0 written_word=Written changed_word='Last changed' ;;
    esac
    line="^$written_word: .* · $changed_word: .*\$"
    [ "$(grep -c "$line" "$file")" = 1 ] || { echo "$file: the line with the two dates is needed, once" >&2; exit 1; }
    now=$(grep -v "$line" "$file" | openssl dgst -sha256 | sed 's/.* //')
    if [ "$now" != "$words" ]; then
        [ "$words" = - ] || changed=$today
        echo "$file: last changed $changed"
    fi
    new="$written_word: $(in_words "$written" "$it") · $changed_word: $(in_words "$changed" "$it")"
    sed "s/$line/$new/" "$file" > "$work/guide"
    cmp -s "$work/guide" "$file" || cat "$work/guide" > "$file"
    echo "$now $written $changed $file" >> "$work/kept"
done < "$kept"
cmp -s "$work/kept" "$kept" || cat "$work/kept" > "$kept"
