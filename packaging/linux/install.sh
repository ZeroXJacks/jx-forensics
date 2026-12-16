#!/bin/sh
# Install JX Forensics for the current user: no root, nothing outside $HOME.
#
# The release tarball has no installer, so a first-time user either runs
# ./JxForensics.Ui from a terminal or unpacks it and hopes their desktop finds
# it. This puts the app where a desktop looks for it:
#
#   ~/.local/lib/jx-forensics/      the program, its CLI and its libraries
#   ~/.local/share/icons/hicolor/   the app icon, in every size the theme uses
#   ~/.local/share/applications/    the menu entry
#   ~/.local/bin/jx-forensics       the command line, on PATH
#
# Run it from the unpacked tarball:   ./install.sh
# Remove it again:                    ./install.sh --uninstall
set -eu

APP_ID=jx-forensics
WM_CLASS=JxForensics.Ui
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/$APP_ID"
LIB_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/lib/$APP_ID"
BIN_DIR="$HOME/.local/bin"
ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor"
DESKTOP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
    rm -rf "$LIB_DIR"
    rm -f "$DESKTOP_DIR/$APP_ID.desktop" "$BIN_DIR/$APP_ID"
    for size in 16 24 32 48 64 128 256 512; do
        rm -f "$ICON_DIR/${size}x${size}/apps/$APP_ID.png"
    done
    say "removed $LIB_DIR, the menu entry and the $APP_ID command"
    say "your scans and settings are untouched"
    exit 0
fi

[ -x "$HERE/JxForensics.Ui" ] || die "run this from the unpacked release folder: JxForensics.Ui is not beside it"
[ -x "$HERE/jx-forensics" ] || die "jx-forensics is missing: the app runs it, and both must be installed together"

mkdir -p "$LIB_DIR" "$BIN_DIR" "$DESKTOP_DIR"

# The program itself. The app looks for jx-forensics beside itself, so the two
# stay in one folder.
cp -f "$HERE/JxForensics.Ui" "$HERE/jx-forensics" "$LIB_DIR/"
for lib in "$HERE"/*.so; do
    [ -e "$lib" ] && cp -f "$lib" "$LIB_DIR/"
done
chmod 755 "$LIB_DIR/JxForensics.Ui" "$LIB_DIR/jx-forensics"

# The command line, reachable as `jx-forensics`.
ln -sf "$LIB_DIR/jx-forensics" "$BIN_DIR/$APP_ID"

# Icons. The tarball carries them under icons/; a source checkout has them in
# assets/icon/png/.
ICONS=""
for candidate in "$HERE/icons" "$HERE/assets/icon/png"; do
    [ -d "$candidate" ] && ICONS="$candidate" && break
done
if [ -n "$ICONS" ]; then
    for size in 16 24 32 48 64 128 256 512; do
        src="$ICONS/app-$size.png"
        if [ -f "$src" ]; then
            mkdir -p "$ICON_DIR/${size}x${size}/apps"
            cp -f "$src" "$ICON_DIR/${size}x${size}/apps/$APP_ID.png"
        fi
    done
    say "installed the icon in $ICON_DIR"
else
    say "note: no icons/ folder beside this script, so the menu entry has no icon"
fi

# Menu entry, with the install path filled in.
sed "s|@EXEC@|$LIB_DIR/JxForensics.Ui|" "$HERE/jx-forensics.desktop" > "$DESKTOP_DIR/$APP_ID.desktop"
chmod 644 "$DESKTOP_DIR/$APP_ID.desktop"

# Refresh the caches when the tools are there; a missing one is not an error.
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -qtf "$ICON_DIR" >/dev/null 2>&1 || true

say "installed JX Forensics to $LIB_DIR"
say "  desktop app: search for \"JX Forensics\", or run $LIB_DIR/JxForensics.Ui"
say "  command line: $BIN_DIR/$APP_ID"
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) say "note: $BIN_DIR is not on PATH, so the command line needs its full path" ;;
esac
say "  WM_CLASS is $WM_CLASS; a desktop matches the window to the entry by that"
