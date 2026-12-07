#!/usr/bin/env bash
# Prints the GitHub release notes for a version: its sections from
# CHANGELOG.md (the crate) and npm/CHANGELOG.md (the npm package), and the
# compare link from CHANGELOG.md. Fails if any of the three is missing, so a
# release can't go out without its notes.
#
#   .github/scripts/release-notes.sh 0.8.2
#
# Run it from the repository root.
set -euo pipefail

version=${1:?usage: release-notes.sh VERSION}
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

cat <<EOF
Published to [crates.io](https://crates.io/crates/common-access-token/$version) and [npm](https://www.npmjs.com/package/@fastly/common-access-token/v/$version).

## common-access-token (Rust crate)

$crate

## @fastly/common-access-token (npm package)

$npm

**Full Changelog**: $compare
EOF
