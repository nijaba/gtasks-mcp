#!/usr/bin/env bash
# Builds a pinned release of gtasks-mcp outside the git working tree and switches the
# `current` link to it, so the service never runs whatever happens to be checked out.
#
#   scripts/deploy.sh build <git-ref>     build releases/<sha> (no switch)
#   scripts/deploy.sh activate <git-ref>  build if needed, point `current` at it, keep `previous`
#   scripts/deploy.sh rollback            swap `current` and `previous`
#   scripts/deploy.sh status              show what `current` and `previous` point at
#
# Releases live in ${GTASKS_RELEASES_DIR:-~/.local/share/gtasks-mcp}. Restarting the service is
# left to you: systemctl --user restart gtasks-mcp
set -euo pipefail

ROOT="${GTASKS_RELEASES_DIR:-$HOME/.local/share/gtasks-mcp}"
RELEASES="$ROOT/releases"
REPO="$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)"
BUN="${BUN:-$(command -v bun || echo "$HOME/.bun/bin/bun")}"

die() { echo "deploy: $*" >&2; exit 1; }

link_target() { [ -L "$ROOT/$1" ] && readlink "$ROOT/$1" || true; }

# Points link $1 at $2 atomically (rename over the old link).
set_link() { ln -sfn "$2" "$ROOT/.$1.tmp" && mv -T "$ROOT/.$1.tmp" "$ROOT/$1"; }

build() {
  local ref="$1" sha dest tmp
  sha="$(git -C "$REPO" rev-parse --verify "$ref^{commit}")" || die "unknown git ref: $ref"
  dest="$RELEASES/${sha:0:12}"
  if [ -f "$dest/.release" ]; then echo "$dest"; return; fi
  [ -x "$BUN" ] || die "bun not found (set BUN=/path/to/bun)"
  mkdir -p "$RELEASES"
  chmod 700 "$ROOT"
  tmp="$(mktemp -d "$RELEASES/.build-XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT
  git -C "$REPO" archive "$sha" | tar -x -C "$tmp"
  (
    cd "$tmp"
    "$BUN" install --frozen-lockfile >&2
    GTASKS_BUILD_COMMIT="${sha:0:12}" "$BUN" run build >&2  # shown by --version (D45)
    rm -rf node_modules
    "$BUN" install --frozen-lockfile --production >&2
    node dist/cli.js --version >&2
  )
  printf 'sha=%s\nref=%s\nbuilt=%s\n' "$sha" "$ref" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp/.release"
  chmod -R go-rwx,u-w "$tmp"
  chmod u+w "$tmp"
  mv -T "$tmp" "$dest"
  trap - EXIT
  echo "$dest"
}

case "${1:-}" in
  build)
    [ $# -eq 2 ] || die "usage: $0 build <git-ref>"
    build "$2"
    ;;
  activate)
    [ $# -eq 2 ] || die "usage: $0 activate <git-ref>"
    dest="$(build "$2")"
    old="$(link_target current)"
    if [ "$old" = "$dest" ]; then echo "already current: $dest"; exit 0; fi
    [ -n "$old" ] && set_link previous "$old"
    set_link current "$dest"
    echo "current -> $dest"
    [ -n "$old" ] && echo "previous -> $old"
    echo "now run: systemctl --user restart gtasks-mcp"
    ;;
  rollback)
    cur="$(link_target current)"; prev="$(link_target previous)"
    [ -n "$prev" ] || die "no previous release to roll back to"
    set_link current "$prev"
    set_link previous "$cur"
    echo "current -> $prev (was $cur)"
    echo "now run: systemctl --user restart gtasks-mcp"
    ;;
  status)
    for l in current previous; do
      t="$(link_target "$l")"
      if [ -n "$t" ]; then echo "$l -> $t ($(grep '^ref=' "$t/.release" 2>/dev/null | cut -d= -f2-))"; else echo "$l: none"; fi
    done
    ;;
  *)
    sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
