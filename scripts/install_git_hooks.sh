#!/bin/sh
# Turn on ReTrace's commit guard in this clone: `git config core.hooksPath .githooks`.
#
# Git never runs a hook from the repository by itself, so each clone opts in once. The guard
# (.githooks/pre-commit) refuses a commit that stages the secrets store, a settings file, a
# database, an .env or key file, the harness token, or content shaped like a known credential.
# ReTrace reads this setting to show the guard's status in Settings > Security; it never sets
# it itself. To turn the guard off again: git config --unset core.hooksPath
set -eu

root=$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)
cd "$root"
if [ ! -f .githooks/pre-commit ]; then
	echo "install_git_hooks: .githooks/pre-commit is missing in $root" >&2
	exit 1
fi
chmod 755 .githooks/pre-commit
git config core.hooksPath .githooks
echo "ReTrace commit guard enabled in $root (core.hooksPath = .githooks)."
