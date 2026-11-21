# Writes a fixed tree into /workspace the first time it runs, then reports
# the tree's digest, in the encoding of tahiti-azure-disk's READER_SCRIPT,
# without lost+found, which only root can read. A later sandbox on the same
# workspace volume reports the same digest only if nothing about the files,
# their permissions, owners, or groups changed between mounts.
set -euo pipefail
cd /workspace
if [ -e .tahiti-probe ]; then
  state=found
else
  mkdir -p src
  printf 'persistent workspace on an encrypted Azure disk\n' > notes.txt
  printf 'fn main() {}\n' > src/main.rs
  printf 'secret' > private
  chmod 600 private
  ln -s ../notes.txt src/link
  printf '1\n' > .tahiti-probe
  state=written
fi
hex() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }
digest=$(find . -mindepth 1 -path ./lost+found -prune -o -print | LC_ALL=C sort | while IFS= read -r path; do
  if [ -L "$path" ]; then kind=l; size=-; content=$(hex "$(readlink "$path")")
  elif [ -f "$path" ]; then kind=f; size=$(stat -c %s "$path"); content=$(sha256sum < "$path" | cut -c1-64)
  elif [ -d "$path" ]; then kind=d; size=-; content=-
  else kind=o; size=-; content=-
  fi
  printf '%s %s %s %s %s\n' "$(hex "$path")" "$kind" "$(stat -c '%a %u %g' "$path")" "$size" "$content"
done | sha256sum | cut -c1-64)
printf 'tahiti-probe state=%s kernel=%s digest=%s\n' "$state" "$(uname -r)" "$digest"
exec sleep 2147483647
