#!/bin/sh
# Install the prebuilt herdr fork used by the herdrup app.
#
# herdr.dev/install.sh installs upstream Herdr, which does not have this fork's
# saved-machine coordination and federation features. This installer selects the
# latest published preview asset, verifies its SHA-256 digest, and
# installs it under the invoking user's home directory. When the manifest names
# a Gitmoot version, that one is installed beside it, unless the user has his own.
# When it names an omp version and there is no omp yet, omp's own installer
# brings it (HERDRUP_NO_OMP=1 skips that).
set -eu
set -f
umask 077

DEFAULT_MANIFEST_URL="https://raw.githubusercontent.com/jerryfane/herdr/master/distribution/preview.json"
EXPECTED_RELEASE_ROOT="https://github.com/jerryfane/herdr/releases/download"
GITMOOT_RELEASE_ROOT="https://github.com/gitmoot/gitmoot/releases/download"
OMP_INSTALLER_URL="https://omp.sh/install"

MANIFEST_URL="${HERDR_MANIFEST_URL:-$DEFAULT_MANIFEST_URL}"
BIN_DIR_REQUESTED="${HERDR_BIN_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }

usage() {
    say "Usage: curl -fsSL https://herdrup.app/install.sh | sh"
    say ""
    say "Installs the latest herdr build for the herdrup app as ~/.local/bin/herdr and"
    say "replaces the herdr that is already there. It takes no arguments except --help."
    say "It also adds the name herdrup for it and, when the build comes with one, the"
    say "matching Gitmoot. A gitmoot you installed yourself is never replaced."
    say "If you have no omp (a coding agent), it runs omp's own installer, about 390 MB."
    say "Set HERDRUP_NO_OMP=1 to leave omp out. An omp you have is never replaced."
    say ""
    say "Set HERDR_BIN_DIR to install into another directory below your home."
}

if [ "$#" -gt 0 ]; then
    case "$1" in
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument '$1'; nothing was installed. See --help." ;;
    esac
fi

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "$1 is required. Install it, then run this again."
}

stat_owner() {
    if stat -c '%u' "$1" >/dev/null 2>&1; then
        stat -c '%u' "$1"
    else
        stat -f '%u' "$1"
    fi
}

stat_mode() {
    if stat -c '%a' "$1" >/dev/null 2>&1; then
        stat -c '%a' "$1"
    else
        stat -f '%Lp' "$1"
    fi
}

require_safe_directory() {
    safe_dir=$1
    [ -d "$safe_dir" ] && [ ! -L "$safe_dir" ] || die "$safe_dir must be a real directory, not a symlink."

    safe_owner=$(stat_owner "$safe_dir") || die "could not determine the owner of $safe_dir."
    [ "$safe_owner" = "$INSTALL_UID" ] || die "$safe_dir is not owned by the current user."

    safe_mode=$(stat_mode "$safe_dir") || die "could not determine the permissions of $safe_dir."
    case "$safe_mode" in
        *[2367]?|*?[2367]) die "$safe_dir must not be writable by group or other users." ;;
    esac
}

validate_home_path() {
    validated_path=$1
    case "$validated_path" in
        "$HOME"/*) validated_relative=${validated_path#"$HOME"/} ;;
        *) die "$validated_path must be an absolute path below HOME ($HOME)." ;;
    esac
    [ -n "$validated_relative" ] || die "refusing to use HOME itself as an install directory."
    case "/$validated_relative/" in
        *"//"*|*"/./"*|*"/../"*) die "$validated_path contains an unsafe path component." ;;
    esac
}

inspect_existing_home_path() {
    inspected_dir=$1
    validate_home_path "$inspected_dir"
    inspected_relative=$validated_relative
    inspected_current=$HOME
    require_safe_directory "$inspected_current"

    saved_ifs=$IFS
    IFS=/
    set -- $inspected_relative
    IFS=$saved_ifs
    for inspected_component do
        inspected_next=$inspected_current/$inspected_component
        if [ -L "$inspected_next" ]; then
            die "$inspected_next is a symlink; refusing to follow it."
        elif [ -e "$inspected_next" ]; then
            require_safe_directory "$inspected_next"
        else
            return 0
        fi
        inspected_current=$inspected_next
    done
}

# Resolve and create a directory component by component. This rejects '..' and
# symlink redirections before a write can escape the invoking user's home.
prepare_home_directory() {
    requested_dir=$1
    validate_home_path "$requested_dir"
    relative_dir=$validated_relative

    prepared_dir=$HOME
    require_safe_directory "$prepared_dir"

    saved_ifs=$IFS
    IFS=/
    set -- $relative_dir
    IFS=$saved_ifs
    for path_component do
        [ -n "$path_component" ] || die "$requested_dir contains an empty path component."
        next_dir=$prepared_dir/$path_component
        if [ -L "$next_dir" ]; then
            die "$next_dir is a symlink; refusing to follow it."
        elif [ -e "$next_dir" ]; then
            require_safe_directory "$next_dir"
        else
            mkdir "$next_dir" || die "could not create $next_dir."
            require_safe_directory "$next_dir"
        fi
        prepared_dir=$next_dir
    done
    PREPARED_DIR=$prepared_dir
}

manifest_value() {
    metadata_key=$1
    awk -v wanted="$metadata_key" '
        index($0, wanted "=") == 1 {
            count += 1
            value = $0
            sub(/^[^=]*=/, "", value)
        }
        END {
            if (count != 1 || value == "") exit 1
            print value
        }
    ' "$METADATA_FILE"
}

file_sha256() {
    case "$SHA256_TOOL" in
        sha256sum) sha256sum < "$1" | awk '{ print $1 }' ;;
        shasum) shasum -a 256 < "$1" | awk '{ print $1 }' ;;
        openssl) openssl dgst -sha256 < "$1" | awk '{ print $NF }' ;;
    esac
}

# Everything after herdr itself is installed goes through these functions.
# src/update/companion.rs follows the same rules after an update.

# 'herdrup' starts the same binary, unless something else has that name.
link_herdrup() {
    link_path=$BIN_DIR/herdrup
    if [ -L "$link_path" ] || [ -e "$link_path" ]; then
        return 0
    fi
    ln -s herdr "$link_path" 2>/dev/null || say "NOTE: could not add the name herdrup in $BIN_DIR."
}

# What the manifest says under companions.$1, in METADATA_FILE: nothing when it
# has no such part.
companion_metadata() {
    METADATA_FILE=$RUN_DIR/$1.env
    awk -v wanted_name="$1" -v wanted_target="$TARGET" '
        {
            line = $0
            sub(/^[[:space:]]*/, "", line)
            indent = length($0) - length(line)
            split(line, parts, "\"")
            key = parts[2]
            value = parts[4]
        }
        indent == 2 { in_companions = (key == "companions"); in_companion = 0 }
        indent == 4 { in_companion = (in_companions && key == wanted_name); in_assets = 0 }
        indent == 6 { in_assets = (in_companion && key == "assets"); in_target = 0 }
        indent == 8 { in_target = (in_assets && key == wanted_target) }
        in_companion && indent == 6 && key == "version" { print "version=" value }
        in_target && indent == 10 && (key == "url" || key == "sha256") { print key "=" value }
    ' "$MANIFEST_FILE" > "$METADATA_FILE" || die "could not read its part of the manifest."
}

# True when the user's herdr config turns [agent_messages] enabled off.
# Missing, unreadable or odd configs keep the default (on) and never fail.
agent_messages_disabled() {
    config_file=${HERDR_CONFIG_PATH:-${XDG_CONFIG_HOME:-$HOME/.config}/herdr/config.toml}
    [ -f "$config_file" ] && [ -r "$config_file" ] || return 1
    awk '
        BEGIN { top_level = 1; in_section = 0; disabled = 0 }
        {
            line = $0
            sub(/\r$/, "", line)
            sub(/[[:space:]]*#.*/, "", line)
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "") next
            # A row of a list ends with a comma. Names may be in quotes.
            row = (line ~ /,$/)
            gsub(/["\047]/, "", line)
            if (line ~ /^\[/ && !row) {
                in_section = (line ~ /^\[[[:space:]]*agent_messages[[:space:]]*\]$/)
                top_level = 0
                next
            }
            if (in_section && line ~ /^enabled[[:space:]]*=[[:space:]]*/) {
                val = line
                sub(/^enabled[[:space:]]*=[[:space:]]*/, "", val)
                if (val == "false") disabled = 1
                else if (val == "true") disabled = 0
            } else if (top_level && line ~ /^agent_messages[[:space:]]*\.[[:space:]]*enabled[[:space:]]*=[[:space:]]*/) {
                val = line
                sub(/^agent_messages[[:space:]]*\.[[:space:]]*enabled[[:space:]]*=[[:space:]]*/, "", val)
                if (val == "false") disabled = 1
                else if (val == "true") disabled = 0
            } else if (top_level && line ~ /^agent_messages[[:space:]]*=[[:space:]]*\{/) {
                disabled = (line ~ /[{,][[:space:]]*enabled[[:space:]]*=[[:space:]]*false[[:space:]]*[,}]/)
            }
        }
        END { exit !disabled }
    ' "$config_file" 2>/dev/null
}

# Run in a subshell: whatever fails here leaves herdr installed.
#
# $state/gitmoot.sha256 holds the checksum of the gitmoot this installer or a
# herdr update put in place. Only a file that still has it may be replaced.
install_gitmoot() {
    die() { printf 'NOTE: Gitmoot was not installed: %s\n' "$*" >&2; exit 1; }

    if agent_messages_disabled; then
        return 0
    fi

    companion_metadata gitmoot
    [ -s "$METADATA_FILE" ] || return 0

    gitmoot_version=$(manifest_value version) || die "the manifest names no version."
    gitmoot_url=$(manifest_value url) || die "the manifest has no binary for $TARGET."
    gitmoot_sha256=$(manifest_value sha256) || die "the manifest has no checksum for $TARGET."
    case "$gitmoot_version" in
        *[!A-Za-z0-9._-]*) die "the manifest contains an invalid version." ;;
        v[0-9]*) ;;
        *) die "the manifest contains an invalid version." ;;
    esac
    case "$TARGET" in
        linux-x86_64) gitmoot_asset=gitmoot_linux_amd64 ;;
        linux-aarch64) gitmoot_asset=gitmoot_linux_arm64 ;;
        macos-x86_64) gitmoot_asset=gitmoot_darwin_amd64 ;;
        macos-aarch64) gitmoot_asset=gitmoot_darwin_arm64 ;;
    esac
    [ "$gitmoot_url" = "$GITMOOT_RELEASE_ROOT/$gitmoot_version/$gitmoot_asset" ] || \
        die "its URL does not resolve to gitmoot/gitmoot: $gitmoot_url"
    case "$gitmoot_sha256" in
        *[!0-9A-Fa-f]*) die "its checksum is not hexadecimal." ;;
    esac
    [ "${#gitmoot_sha256}" -eq 64 ] || die "its checksum is not a SHA-256 digest."
    gitmoot_sha256=$(printf '%s\n' "$gitmoot_sha256" | awk '{ print tolower($0) }')

    gitmoot=$BIN_DIR/gitmoot
    state_requested=${XDG_STATE_HOME:-$HOME/.local/state}/herdr
    marker=$state_requested/gitmoot.sha256
    old_sha256=
    if [ -L "$gitmoot" ] || [ -e "$gitmoot" ]; then
        if [ -f "$gitmoot" ] && [ ! -L "$gitmoot" ] && [ -f "$marker" ] && [ ! -L "$marker" ]; then
            old_sha256=$(file_sha256 "$gitmoot") || die "could not read $gitmoot."
        fi
        if [ -z "$old_sha256" ] || \
            ! awk -v wanted="$old_sha256" '$0 == wanted { found = 1 } END { exit !found }' "$marker"; then
            say "Using your own Gitmoot at $gitmoot; it was not changed."
            return 0
        fi
        [ "$old_sha256" != "$gitmoot_sha256" ] || return 0
    else
        own_gitmoot=$(command -v gitmoot 2>/dev/null || :)
        if [ -n "$own_gitmoot" ]; then
            say "Using your own Gitmoot at $own_gitmoot; it was not changed."
            return 0
        fi
    fi

    prepare_home_directory "$state_requested"

    gitmoot_download=$RUN_DIR/gitmoot
    curl -q --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 10 --max-time 180 \
        --max-filesize 104857600 \
        "$gitmoot_url" -o "$gitmoot_download" || die "could not download $gitmoot_asset $gitmoot_version."
    [ -s "$gitmoot_download" ] && [ ! -L "$gitmoot_download" ] || die "the download is empty or unsafe."
    [ "$(file_sha256 "$gitmoot_download")" = "$gitmoot_sha256" ] || die "the downloaded checksum did not match."

    gitmoot_temp=
    marker_temp=
    trap 'rm -f "$gitmoot_temp" "$marker_temp"' 0
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    gitmoot_temp=$(mktemp "$BIN_DIR/.gitmoot-install.XXXXXX") || die "could not create a staging file in $BIN_DIR."
    marker_temp=$(mktemp "$state_requested/.gitmoot.sha256.XXXXXX") || die "could not write to $state_requested."
    cp "$gitmoot_download" "$gitmoot_temp" || die "could not stage it in $BIN_DIR."
    chmod 0755 "$gitmoot_temp" || die "could not make it executable."
    # Both checksums count until the file is in place, so that a stop in between
    # never turns our own file into one that looks like the user's.
    printf '%s\n' "$gitmoot_sha256" $old_sha256 > "$marker_temp" || die "could not write to $state_requested."
    mv -f "$marker_temp" "$marker" || die "could not write $marker."
    if ! mv -f "$gitmoot_temp" "$gitmoot"; then
        [ -n "$old_sha256" ] || rm -f "$marker"
        die "could not activate it in $BIN_DIR."
    fi
    say "Installed $gitmoot $gitmoot_version"
    [ -z "$old_sha256" ] || printf '%s\n' "$gitmoot_sha256" > "$marker" || :
}

# The last line a failed command wrote to $1.
last_line() {
    awk 'NF { line = $0 } END { print line }' "$1"
}

# Run in a subshell, like install_gitmoot. Only a first install brings omp: it
# updates itself, so an omp that is there is never replaced.
install_omp() {
    die() { printf 'NOTE: omp was not installed: %s\n' "$*" >&2; exit 1; }

    [ "${HERDRUP_NO_OMP:-}" != 1 ] || return 0
    companion_metadata omp
    [ -s "$METADATA_FILE" ] || return 0
    omp_version=$(manifest_value version) || die "the manifest names no version."
    case "$omp_version" in
        *[!A-Za-z0-9.-]*) die "the manifest contains an invalid version." ;;
        v[0-9]*) ;;
        *) die "the manifest contains an invalid version." ;;
    esac

    omp_found=$(command -v omp 2>/dev/null || :)
    for omp_path in "$BIN_DIR/omp" "$HOME/.bun/bin/omp" "$HOME/.local/bin/omp"; do
        if [ -L "$omp_path" ] || [ -e "$omp_path" ]; then
            omp_found=$omp_path
        fi
    done
    if [ -z "$omp_found" ]; then
        omp_log=$RUN_DIR/omp.log
        curl -q --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 10 --max-time 30 \
            --max-filesize 1048576 \
            "$OMP_INSTALLER_URL" -o "$RUN_DIR/omp-install.sh" || die "could not download its installer."
        say "Installing omp $omp_version, about 390 MB; this can take a few minutes..."
        # It checks omp's signed release itself and writes only $BIN_DIR/omp.
        if ! PI_INSTALL_DIR=$BIN_DIR sh "$RUN_DIR/omp-install.sh" --binary --ref "$omp_version" \
            < /dev/null > "$omp_log" 2>&1; then
            # Nothing was there before; do not leave an omp that cannot start.
            rm -f "$BIN_DIR/omp"
            die "$(last_line "$omp_log")"
        fi
        say "Installed $BIN_DIR/omp $omp_version"
    fi
    connect_omp
}

# Give omp the add-ons of herdr and Gitmoot. Both commands write one file of
# their own in omp's extension folder; running them again changes nothing.
connect_omp() {
    die() { printf 'NOTE: omp was not connected: %s\n' "$*" >&2; exit 1; }

    # omp makes its folder only when it first runs.
    case "${PI_CODING_AGENT_DIR:-}" in
        "")
            case "${PI_CONFIG_DIR:-}" in
                /*) omp_agent_dir=$PI_CONFIG_DIR/agent ;;
                *) omp_agent_dir=$HOME/${PI_CONFIG_DIR:-.omp}/agent ;;
            esac
            ;;
        "~" | "~/"*) omp_agent_dir=$HOME${PI_CODING_AGENT_DIR#"~"} ;;
        *) omp_agent_dir=$PI_CODING_AGENT_DIR ;;
    esac
    mkdir -p "$omp_agent_dir" || die "could not create $omp_agent_dir."

    add_on herdr-omp-agent-state.ts HERDR_INTEGRATION_ID=omp "$destination" integration install omp
    gitmoot=$BIN_DIR/gitmoot
    [ -x "$gitmoot" ] || gitmoot=$(command -v gitmoot 2>/dev/null) || return 0
    # Gitmoot knows only this variable. herdr must not get it: there it also
    # names Pi's folder, and herdr refuses one folder for both.
    PI_CODING_AGENT_DIR=$omp_agent_dir
    export PI_CODING_AGENT_DIR
    add_on 00-gitmoot-inbox.ts GITMOOT_OMP_ADDON_VERSION= "$gitmoot" plugin install omp
}

# add_on FILE MARK COMMAND...: run COMMAND, which writes FILE, unless the user
# has a FILE of his own there: a link, or one without the add-on's MARK.
add_on() {
    add_on_path=$omp_agent_dir/extensions/$1
    add_on_mark=$2
    shift 2
    if [ -L "$add_on_path" ] || [ -e "$add_on_path" ]; then
        if [ -L "$add_on_path" ] || [ ! -f "$add_on_path" ] || \
            ! awk -v mark="$add_on_mark" 'index($0, mark) { found = 1 } END { exit !found }' "$add_on_path"; then
            say "Kept your own $add_on_path."
            return 0
        fi
    fi
    "$@" < /dev/null > "$RUN_DIR/add-on.log" 2>&1 || \
        printf 'NOTE: omp was not connected: %s\n' "$(last_line "$RUN_DIR/add-on.log")" >&2
}

case "$HOME" in
    /*) ;;
    *) die "HOME must be a non-empty absolute path." ;;
esac
[ "$HOME" != "/" ] || die "refusing to install with HOME set to /."
validate_home_path "$BIN_DIR_REQUESTED"

for required_command in awk chmod cp curl id mkdir mktemp mv rm stat uname; do
    require_command "$required_command"
done

case $(uname -s 2>/dev/null || :) in
    Linux) target_os=linux ;;
    Darwin) target_os=macos ;;
    *) die "this binary installer supports Linux and macOS only." ;;
esac
case $(uname -m 2>/dev/null || :) in
    x86_64|amd64) target_arch=x86_64 ;;
    aarch64|arm64) target_arch=aarch64 ;;
    *) die "this installer does not have a binary for this CPU architecture." ;;
esac
TARGET=$target_os-$target_arch
ASSET_NAME=herdr-$TARGET

INSTALL_UID=$(id -u 2>/dev/null) || die "could not determine the current user."
case "$INSTALL_UID" in
    ''|*[!0-9]*) die "id returned an invalid user identifier." ;;
esac
inspect_existing_home_path "$BIN_DIR_REQUESTED"

RUN_DIR=$(mktemp -d "${TMPDIR:-/tmp}/herdr-fork-installer.XXXXXX") || die "could not create a private download directory."
case "$RUN_DIR" in
    /*/herdr-fork-installer.*) ;;
    *) die "mktemp returned an unsafe download directory." ;;
esac
TEMP_BINARY=
cleanup() {
    cleanup_status=$?
    trap - 0 HUP INT TERM
    if [ -n "$TEMP_BINARY" ]; then
        case "$TEMP_BINARY" in
            "$BIN_DIR"/.herdr-install.*) rm -f "$TEMP_BINARY" || : ;;
        esac
    fi
    case "$RUN_DIR" in
        /*/herdr-fork-installer.*) rm -rf "$RUN_DIR" || : ;;
    esac
    exit "$cleanup_status"
}
trap cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

MANIFEST_FILE=$RUN_DIR/preview.json
METADATA_FILE=$RUN_DIR/asset.env
DOWNLOADED_BINARY=$RUN_DIR/herdr

say "Fetching the latest herdrup build"
curl -q --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 10 --max-time 30 \
    --max-filesize 5242880 \
    "$MANIFEST_URL" -o "$MANIFEST_FILE" || die "could not download the fork preview manifest."
[ -s "$MANIFEST_FILE" ] && [ ! -L "$MANIFEST_FILE" ] || die "the fork preview manifest is empty or unsafe."

BUILD_ID=$(awk -F '"' '
    /^  "build_id"[[:space:]]*:/ { print $4; count += 1 }
    END { if (count != 1) exit 1 }
' "$MANIFEST_FILE") || die "the fork preview manifest does not contain one current build_id."
case "$BUILD_ID" in
    ''|*[!A-Za-z0-9._-]*) die "the fork preview manifest contains an invalid build_id." ;;
esac

# Read only builds[build_id].assets[target]. The manifest also archives older
# builds with the same target names, so selecting the first matching target
# would silently install the wrong release.
awk -v wanted_build="$BUILD_ID" -v wanted_target="$TARGET" '
    function indentation(line, prefix) {
        prefix = line
        sub(/[^[:space:]].*$/, "", prefix)
        return length(prefix)
    }
    function trimmed(line) {
        sub(/^[[:space:]]*/, "", line)
        return line
    }
    function quoted_value(line, parts) {
        split(line, parts, "\"")
        return parts[4]
    }
    {
        indent = indentation($0)
        line = trimmed($0)

        if (indent == 2 && line ~ /^"builds"[[:space:]]*:/) {
            in_builds = 1
            next
        }
        if (in_builds && indent == 4 && line ~ /^"/) {
            split(line, key_parts, "\"")
            in_build = (key_parts[2] == wanted_build)
            in_assets = 0
            in_target = 0
            next
        }
        if (!in_build) next

        if (indent == 6 && line ~ /^"tag"[[:space:]]*:/) {
            print "tag=" quoted_value(line)
            next
        }
        if (indent == 6 && line ~ /^"assets"[[:space:]]*:/) {
            in_assets = 1
            next
        }
        if (in_assets && indent == 8 && line ~ /^"/) {
            split(line, key_parts, "\"")
            in_target = (key_parts[2] == wanted_target)
            next
        }
        if (!in_target) next
        if (indent == 10 && line ~ /^"url"[[:space:]]*:/) {
            print "url=" quoted_value(line)
        } else if (indent == 10 && line ~ /^"sha256"[[:space:]]*:/) {
            print "sha256=" quoted_value(line)
        }
    }
' "$MANIFEST_FILE" > "$METADATA_FILE" || die "could not parse the fork preview manifest."

TAG=$(manifest_value tag) || die "the current fork preview build is missing one release tag."
URL=$(manifest_value url) || die "the current fork preview build has no binary for $TARGET."
SHA256=$(manifest_value sha256) || die "the current fork preview build has no checksum for $TARGET."

case "$TAG" in
    preview-*) ;;
    *) die "the fork preview manifest contains an invalid release tag." ;;
esac
tag_suffix=${TAG#preview-}
[ -n "$tag_suffix" ] || die "the fork preview manifest contains an empty release tag."
case "$TAG" in
    *[!A-Za-z0-9._-]*) die "the fork preview manifest contains an invalid release tag." ;;
esac
EXPECTED_URL=$EXPECTED_RELEASE_ROOT/$TAG/$ASSET_NAME
[ "$URL" = "$EXPECTED_URL" ] || die "the fork preview asset URL does not resolve to jerryfane/herdr: $URL"
case "$SHA256" in
    *[!0-9A-Fa-f]*) die "the fork preview asset checksum is not hexadecimal." ;;
esac
[ "${#SHA256}" -eq 64 ] || die "the fork preview asset checksum is not a SHA-256 digest."
SHA256=$(printf '%s\n' "$SHA256" | awk '{ print tolower($0) }')

if command -v sha256sum >/dev/null 2>&1; then
    SHA256_TOOL=sha256sum
elif command -v shasum >/dev/null 2>&1; then
    SHA256_TOOL=shasum
elif command -v openssl >/dev/null 2>&1; then
    SHA256_TOOL=openssl
else
    die "SHA-256 verification requires sha256sum, shasum, or openssl."
fi

say "Downloading $TAG for $TARGET"
curl -q --proto '=https' --tlsv1.2 -fsSL --retry 3 --connect-timeout 10 --max-time 180 \
    --max-filesize 104857600 \
    "$URL" -o "$DOWNLOADED_BINARY" || die "could not download $ASSET_NAME; the installed binary was not changed."
[ -s "$DOWNLOADED_BINARY" ] && [ ! -L "$DOWNLOADED_BINARY" ] || die "the downloaded herdrup binary is empty or unsafe."

ACTUAL_SHA256=$(file_sha256 "$DOWNLOADED_BINARY")
[ "$ACTUAL_SHA256" = "$SHA256" ] || die "downloaded herdrup checksum did not match; the installed binary was not changed."

prepare_home_directory "$BIN_DIR_REQUESTED"
BIN_DIR=$PREPARED_DIR
destination=$BIN_DIR/herdr
[ ! -L "$destination" ] || die "$destination is a symlink; refusing to replace it."
[ ! -d "$destination" ] || die "$destination is a directory; refusing to replace it."

# Create beside the destination so the final rename stays on one filesystem.
# A failed copy or chmod leaves an existing binary untouched; a successful mv
# atomically replaces it.
TEMP_BINARY=$(mktemp "$BIN_DIR/.herdr-install.XXXXXX") || die "could not create an installation staging file in $BIN_DIR."
cp "$DOWNLOADED_BINARY" "$TEMP_BINARY" || die "could not stage the new herdrup binary; the installed binary was not changed."
chmod 0755 "$TEMP_BINARY" || die "could not make the staged herdrup binary executable; the installed binary was not changed."
mv -f "$TEMP_BINARY" "$destination" || die "could not activate the new herdrup binary; the installed binary was not changed."
TEMP_BINARY=
say "Installed $destination from $TAG"

hash -r 2>/dev/null || :
link_herdrup
( install_gitmoot ) || :
( install_omp ) || :

resolved_herdr=$(command -v herdr 2>/dev/null || :)
if [ "$resolved_herdr" != "$destination" ]; then
    say ""
    if [ -n "$resolved_herdr" ]; then
        say "NOTE: 'herdr' currently resolves to $resolved_herdr, not $destination."
    else
        say "NOTE: $BIN_DIR is not on PATH, so 'herdr' will not be found yet."
    fi
    say "Add this installation directory to PATH in your shell configuration:"
    say "  $BIN_DIR"
    say "Then run 'herdr pair'."
    say "You can also run it directly:"
    say "  $destination pair"
else
    say ""
    say "Next: run  herdr pair  and scan the code with the herdrup app."
fi
