# ReTrace commit guard: the rules, shared by pre-commit, pre-merge-commit and pre-push.
# POSIX sh; needs only git and the POSIX tools. Sourced, never run on its own.
#
# A path is refused when it is ReTrace state or configuration (`forbidden_reason`), and added
# content is refused when it is shaped like a known credential (`patterns`). Nothing matched is
# ever printed: only the path, the kind of credential and the line numbers.
#
# The expressions mirror reforge/secret_store.py KEY_PATTERNS; tests keep the two equal.

LC_ALL=C
export LC_ALL
# A file name is a file name: never a glob or a pathspec magic word (`:(exclude)`, `*`, `[ab]`).
GIT_LITERAL_PATHSPECS=1
export GIT_LITERAL_PATHSPECS
TAB=$(printf '\t')
NL='
'

patterns() {
	cat <<'EOF'
AWS access key id	(AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}
Google API key	AIza[0-9A-Za-z_-]{30,}
GitHub token	(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}
GitHub fine-grained token	github_pat_[0-9A-Za-z_]{20,}
GitLab token	glpat-[0-9A-Za-z_-]{10,}
Slack token	xox[abposr]-[0-9A-Za-z-]{10,}
Anthropic key	sk-ant-[0-9A-Za-z_-]{10,}
OpenRouter key	sk-or-[0-9A-Za-z_-]{20,}
OpenAI key	sk-(proj-)?[0-9A-Za-z]{32,}
OpenAI project or service key	sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{40,}
Hugging Face token	hf_[A-Za-z0-9]{30,}
Stripe key	(sk|rk)_(live|test)_[0-9A-Za-z]{10,}
private key block	-----BEGIN [A-Z ]*PRIVATE KEY-----
JSON Web Token	eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}
EOF
}

forbidden_reason() {
	case $1 in
		projects/* | sessions/* | jobs/* | workspace/* | uploads/* | audit/* | library/*)
			echo "ReTrace state (${1%%/*}/)"
			return ;;
	esac
	base=${1##*/}
	case $base in
		.reforge_secrets.json | .reforge_secrets.json.*) echo "the secrets store" ;;
		.reforge_harness_token | .reforge_harness_token.*) echo "the harness token" ;;
		settings.json) echo "a settings file" ;;
		mcp.servers.json) echo "an MCP server catalogue (its env entries can hold credentials)" ;;
		servers_state.json) echo "ReTrace state (servers_state.json)" ;;
		*.db | *.db-* | *.db.* | *.sqlite | *.sqlite3) echo "a database" ;;
		.env*) echo "an environment file" ;;
		*.pem | *.key) echo "a key or certificate file" ;;
	esac
}

# Reads a unified diff of ONE file on stdin; prints "<new line number><TAB><text>" for each
# added line. `+++ ` is a header only before the first hunk: after it, a line that starts with
# `+++` is added content that itself starts with `++`.
added_from_diff() {
	awk -v tab="$TAB" '
		/^diff --git / { hunk = 0; next }
		/^@@ / {
			hunk = 1
			n = $3; sub(/^\+/, "", n); sub(/,.*/, "", n); line = n + 0; next
		}
		!hunk { next }
		/^\+/ { print line tab substr($0, 2); line++; next }
		/^ / { line++ }
	'
}

# $1: lines "<number><TAB><text>" ("-" for binary content). Prints one finding per kind.
scan_lines() {
	_lines=$1
	patterns | while IFS=$TAB read -r kind rx; do
		where=$(printf '%s\n' "$_lines" | cut -f2- | grep -n -E -e "$rx" \
			| cut -d: -f1 | head -n 5)
		[ -n "$where" ] || continue
		if [ "${_lines%%"$TAB"*}" = "-" ]; then
			echo "looks like a credential ($kind), in binary content"
			continue
		fi
		numbers=""
		for i in $where; do
			numbers="$numbers $(printf '%s\n' "$_lines" | sed -n "${i}p" | cut -f1)"
		done
		echo "looks like a credential ($kind), line(s):$numbers"
	done
}

problems=""
note() { problems="$problems$NL  $1"; }

# Checks the paths `list_paths` prints, one per line. Each hook defines:
#   list_paths          the paths to check (added, copied, modified, renamed, type-changed)
#   path_readable PATH  whether its new content can be read
#   path_is_binary PATH whether git sees it as binary
#   path_diff PATH      its unified diff (-U0, no textconv)
#   path_blob PATH      its new content
# $1: a prefix for every problem ("" or "commit <id>: ").
check_paths() {
	_prefix=$1
	_staged=$(list_paths) || {
		note "${_prefix}the changed files could not be listed"
		return
	}
	old_ifs=$IFS
	IFS=$NL
	set -f
	for path in $_staged; do
		IFS=$old_ifs
		reason=$(forbidden_reason "$path")
		if [ -n "$reason" ]; then
			note "$_prefix$path: $reason must never be committed"
		elif ! path_readable "$path"; then
			note "$_prefix$path: the content could not be read (an unusual file name?)"
		else
			if path_is_binary "$path"; then
				lines=$(path_blob "$path" | tr -c '[:print:]\n' '\n' | sed "s/^/-${TAB}/")
			else
				lines=$(path_diff "$path" | added_from_diff)
			fi
			if [ -n "$lines" ]; then
				hits=$(scan_lines "$lines")
				if [ -n "$hits" ]; then
					IFS=$NL
					for hit in $hits; do
						note "$_prefix$path: $hit"
					done
					IFS=$old_ifs
				fi
			fi
		fi
		IFS=$NL
	done
	IFS=$old_ifs
	set +f
}

# Prints the refusal and exits 1 when anything was found; returns otherwise.
report() {
	[ -n "$problems" ] || return 0
	cat >&2 <<EOF
ReTrace commit guard: $1 was refused.$problems

Keys and tokens belong in ReTrace's secrets store (Settings > Models & keys), kept in the config
directory outside this checkout; settings files, databases and project folders are per-install
state.
Unstage a file with:  git restore --staged <path>
Rotate any key that was ever written into a tracked file.
If you are certain this is not a secret (a test fixture: split it into adjacent string literals,
see tests/test_no_secret_literals.py), git's own --no-verify skips this check.
EOF
	exit 1
}
