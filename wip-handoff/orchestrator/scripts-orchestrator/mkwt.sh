#!/bin/sh
# usage: mkwt.sh <package>   — creates the worktree, AGENTS.md, node_modules symlink and .agent-task.md
set -e
ROOT=/Users/auriga-macmini/GitHub/ninedter/pcap-hunter
WTD=/Users/auriga-macmini/GitHub/ninedter/pcap-hunter-wt
P="$1"; WT="$WTD/$P"
git -C "$ROOT" worktree add "$WT" -b "wt/$P" claude/review-roadmap >/dev/null
cp "$ROOT/AGENTS.md" "$WT/AGENTS.md"
ln -sfn "$ROOT/prototype-friendly-ui/node_modules" "$WT/prototype-friendly-ui/node_modules"
sed -e "s|__WT__|$WT|g" -e "s|__BRANCH__|wt/$P|g" -e "s|__NAME__|$P|g" "$ROOT/.orchestrator/preamble.md" > "$WT/.agent-task.md"
cat "$ROOT/.orchestrator/task-$P.md" >> "$WT/.agent-task.md"
echo "$WT"
