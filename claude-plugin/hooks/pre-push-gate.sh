#!/usr/bin/env bash
# Before Claude runs `git push`, gate on findings that are new since the upstream branch.
# Off: export NFR_MAGIC_PUSH_GATE=off. Threshold: NFR_MAGIC_FAIL_ON (default high).
set -u
input=$(cat)
cmd=$(printf '%s' "$input" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tool_input",{}).get("command",""))' 2>/dev/null)
case "$cmd" in *"git push"*) ;; *) exit 0 ;; esac
[ "${NFR_MAGIC_PUSH_GATE:-on}" = "off" ] && exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0
base=$(git rev-parse --abbrev-ref --symbolic-full-name '@{upstream}' 2>/dev/null || echo origin/main)
git rev-parse --verify -q "$base" >/dev/null || exit 0
if command -v nfr-magic >/dev/null 2>&1; then run=(nfr-magic); else run=(uvx --from git+https://github.com/wilfgrainger/nfr-magic nfr-magic); fi
out=$(mktemp -d)
report=$("${run[@]}" ci . --out "$out" --base "$base" --fail-on "${NFR_MAGIC_FAIL_ON:-high}" 2>&1)
code=$?
if [ $code -eq 1 ]; then
  { echo "nfr-magic push gate: new findings since $base. Fix them, suppress with a reason in .nfr-magic.json, or set NFR_MAGIC_PUSH_GATE=off."
    printf '%s\n' "$report" | grep -E '^(diff:|  NEW )' | head -20; } >&2
  exit 2
fi
exit 0
