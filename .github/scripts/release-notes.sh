#!/usr/bin/env bash
# Prints the GitHub release notes for a version: its sections from
# CHANGELOG.md (the crate) and npm/CHANGELOG.md (the npm package), and the
# compare link from CHANGELOG.md. Fails if any of the three is missing, so a
# release can't go out without its notes.
#
#   .github/scripts/release-notes.sh 0.8.2
#   .github/scripts/release-notes.sh 0.8.2 --pull-requests
#
# --pull-requests also lists the pull requests merged since the previous
# version (from the compare link), as GitHub generates them, ahead of the
# CHANGELOG sections. That needs the
# version's tag pushed, and gh authenticated (GH_TOKEN); GH_REPO defaults to
# fastly/rust-cat. Without it the script reads only local files.
#
# Run it from the repository root.
set -euo pipefail

usage="usage: release-notes.sh VERSION [--pull-requests]"
if [ $# -lt 1 ] || [ $# -gt 2 ]; then
  echo "$usage" >&2
  exit 2
fi
version=$1
pull_requests=false
case ${2-} in
  "") ;;
  --pull-requests) pull_requests=true ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
repo=https://github.com/fastly/rust-cat

# section FILE: the body of FILE's "## [VERSION]" section, without the
# heading. In-page links (#anchor) would break in a release, so they're
# pointed at FILE as of the version's tag. Leading and trailing blank lines
# are dropped.
section() {
  awk -v heading="## [$version]" '
    index($0, heading) == 1 { found = 1; next }
    found && /^## \[/ { exit }
    found { print }
  ' "$1" |
    sed -E "s|\]\(#|](${repo}/blob/${version}/$1#|g" |
    awk 'NF { started = 1; for (; blanks > 0; blanks--) print ""; print; next }
         started { blanks++ }'
}

fail() {
  echo "::error::$1" >&2
  exit 1
}

crate=$(section CHANGELOG.md)
[ -n "$crate" ] || fail "CHANGELOG.md has no \"## [$version]\" section"
npm=$(section npm/CHANGELOG.md)
[ -n "$npm" ] || fail "npm/CHANGELOG.md has no \"## [$version]\" section"
compare=$(awk -v ref="[$version]: " \
  'index($0, ref) == 1 { print substr($0, length(ref) + 1); exit }' CHANGELOG.md)
[ -n "$compare" ] || fail "CHANGELOG.md has no \"[$version]: \" compare link"

prs=""
if $pull_requests; then
  # The compare link is .../compare/PREVIOUS...VERSION.
  previous=${compare##*/compare/}
  [ "$previous" != "$compare" ] && [ "${previous%"...$version"}" != "$previous" ] ||
    fail "the [$version] compare link isn't .../compare/PREVIOUS...$version"
  previous=${previous%"...$version"}
  # GitHub's list, without its own compare link (the notes end with one),
  # under a heading of ours. The previous release's own PR is dropped: it
  # can fall in the range when that release was tagged on the PR's head.
  prs=$(gh api "repos/${GH_REPO:-fastly/rust-cat}/releases/generate-notes" \
      -f tag_name="$version" -f previous_tag_name="$previous" --jq .body |
    grep -vF "* Release $previous by " |
    grep -v '^\*\*Full Changelog\*\*' |
    sed "s/^## What's Changed$/## Pull requests/" |
    awk 'NF { started = 1; for (; blanks > 0; blanks--) print ""; print; next }
         started { blanks++ }')
fi

cat <<EOF
Published to [crates.io](https://crates.io/crates/common-access-token/$version) and [npm](https://www.npmjs.com/package/@fastly/common-access-token/v/$version).
${prs:+
$prs
}
## common-access-token (Rust crate)

$crate

## @fastly/common-access-token (npm package)

$npm

**Full Changelog**: $compare
EOF
