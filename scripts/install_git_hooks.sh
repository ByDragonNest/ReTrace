#!/bin/sh
# Turn on ReTrace's commit guard in this clone: `git config core.hooksPath .githooks`.
#
# Git never runs a hook from the repository by itself, so each clone opts in once. The guard
# refuses a commit, a merge commit or a push that carries the secrets store, a settings file, an
# MCP catalogue, a database, ReTrace's state folders, an .env or key file, the harness token, or
# content shaped like a known credential (.githooks/pre-commit, pre-merge-commit, pre-push).
# ReTrace reads this setting to show the guard's status in Settings > Security; it never sets
# it itself. To turn the guard off again: git config --unset core.hooksPath
set -eu

root=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
cd "$root"
for hook in pre-commit pre-merge-commit pre-push; do
	if [ ! -f ".githooks/$hook" ]; then
		echo "install_git_hooks: .githooks/$hook is missing in $root" >&2
		exit 1
	fi
	chmod 755 ".githooks/$hook"
done
# Hooks already in the clone's own hooks folder stop running once core.hooksPath points
# elsewhere: say which, so nothing is lost silently.
# (git's own folder, not `--git-path hooks`, which follows core.hooksPath once it is set)
own="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null \
	|| git rev-parse --git-common-dir)/hooks"
if [ -d "$own" ]; then
	others=""
	for f in "$own"/*; do
		[ -f "$f" ] || continue
		case $f in *.sample) continue ;; esac
		others="$others ${f##*/}"
	done
	if [ -n "$others" ]; then
		echo "install_git_hooks: warning: $own holds hooks that git will no longer run once" \
			"core.hooksPath is .githooks:$others. Merge what they do into .githooks or run" \
			"them yourself." >&2
	fi
fi
git config core.hooksPath .githooks
echo "ReTrace commit guard enabled in $root (core.hooksPath = .githooks)."
