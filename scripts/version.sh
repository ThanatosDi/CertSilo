#!/bin/sh
# Print the version of the checked-out commit (used by the Dockerfile):
#   tagged commit           the tag, e.g. v1.0.0
#   dev or main             the next release candidate, e.g. v1.0.0-rc.2 after v1.0.0-rc.1
#   any other branch        branch and commit, e.g. feat/x+1a2b3c4
#   no branch (e.g. in CI)  the commit
# Prints nothing outside of a git repository.
set -eu

# The repository may belong to another user than the one of the build container.
# versionsort: v1.0.0-rc.1 is older than v1.0.0.
git() { command git -c safe.directory='*' -c versionsort.suffix=-rc. "$@"; }

commit=$(git rev-parse --short HEAD 2>/dev/null) || exit 0

tag=$(git tag --points-at HEAD --list 'v[0-9]*' --sort=-v:refname | head -n 1)
if [ -n "$tag" ]; then
  echo "$tag"
  exit
fi

branch=$(git symbolic-ref --quiet --short HEAD || true)
case $branch in
  '') echo "$commit" ;;
  dev | main)
    # Of all tags, also those that are not in the history of this branch. Only the formats that
    # can be counted up; grep fails if there are none.
    latest=$(git tag --list 'v[0-9]*' --sort=-v:refname |
      { grep -E '^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$' || true; } | head -n 1)
    case $latest in
      '') echo "$branch+$commit" ;;
      *-rc.*) echo "${latest%-rc.*}-rc.$((${latest##*-rc.} + 1))" ;;
      *) echo "${latest%.*}.$((${latest##*.} + 1))-rc.1" ;;
    esac
    ;;
  *) echo "$branch+$commit" ;;
esac
