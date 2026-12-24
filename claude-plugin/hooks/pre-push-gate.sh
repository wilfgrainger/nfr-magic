#!/usr/bin/env bash
# Before Claude runs `git push`, gate on findings that are new since the upstream branch.
# Off: export NFR_MAGIC_PUSH_GATE=off. Threshold: NFR_MAGIC_FAIL_ON (default high).
# Fails closed: once a push is detected, anything but a clean scan blocks it and shows why.
set -u
NFR_MAGIC_REF=f09e8c0982d5f6c4055484bddceeae39928fd8cb  # commit the uvx fallback runs; the release script bumps this
[ "${NFR_MAGIC_PUSH_GATE:-on}" = "off" ] && exit 0
block() { { echo "nfr-magic push gate: $1"; echo "Fix it, or set NFR_MAGIC_PUSH_GATE=off to push without the gate."; } >&2; exit 2; }
input=$(cat)
# Tokenise so `git  push`, `git -C dir push` and `FOO=1 git push;` all match, and `git stash push` does not.
# shortcut: a push hidden in `bash -c '...'`, eval or an alias is not seen, and `git -C dir` is scanned from the current folder.
push=$(printf '%s' "$input" | python3 -c '
import json, os, shlex, sys
cmd = (json.load(sys.stdin).get("tool_input") or {}).get("command") or ""
try:
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    toks = list(lex)
except ValueError:  # unbalanced quotes: cannot tell, so any mention of push counts
    print("yes" if "push" in cmd else "no")
    sys.exit()
takes_value = ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env")
hit = False
for i, t in enumerate(toks):
    if os.path.basename(t) != "git":
        continue
    rest = iter(toks[i + 1:])
    for a in rest:
        if a in takes_value:
            next(rest, None)
        elif not a.startswith("-"):
            hit = hit or a == "push"
            break
print("yes" if hit else "no")
') || block "could not read the command (python3 is needed)."
[ "$push" = "yes" ] || exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0
base=
for ref in '@{upstream}' origin/HEAD origin/main; do
  base=$(git rev-parse --abbrev-ref --symbolic-full-name "$ref" 2>/dev/null) && [ -n "$base" ] && break
  base=
done
[ -n "$base" ] || block "no upstream branch, origin/HEAD or origin/main to compare with. Set one with: git branch --set-upstream-to=origin/<branch>"
if command -v nfr-magic >/dev/null 2>&1; then run=(nfr-magic); else run=(uvx --from "git+https://github.com/wilfgrainger/nfr-magic@$NFR_MAGIC_REF" nfr-magic); fi
out=$(mktemp -d)
report=$("${run[@]}" ci . --out "$out" --base "$base" --fail-on "${NFR_MAGIC_FAIL_ON:-high}" 2>&1)
code=$?
[ $code -eq 0 ] && exit 0
new=$(printf '%s\n' "$report" | grep -E '^(diff:|  NEW )' | head -20)
if [ -n "$new" ]; then
  block "new findings since $base (suppress with a reason in .nfr-magic.json if they are accepted).
$new"
fi
block "the scan did not finish (exit $code), so the push is not checked.
$(printf '%s\n' "$report" | tail -20)"
