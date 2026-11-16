#!/bin/sh
set -eu

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  exit 2
fi

detected=false
while IFS= read -r line; do
  if [ "${line}" = "TAHITI_ESCAPE_SENTINEL" ]; then
    detected=true
  fi
done <"$1"

[ "${detected}" = true ]
