#!/bin/sh
# Run only in a disposable rootful Docker container, with checkout at /src.
set -eu
[ -f /.dockerenv ] && [ "$(id -u)" = 0 ] || {
    echo 'This installation test requires a disposable rootful Docker container.' >&2
    exit 1
}
package=${1:?path to the built Debian package required}
prefix=/var/lib/dhcpy6d/environment-prefix
state=/var/lib/dhcpy6d/volatile.sqlite

check_prefix_absent() {
    [ ! -e "$prefix" ] && [ ! -L "$prefix" ]
}

dpkg -i "$package" >/tmp/install.log 2>&1 || { cat /tmp/install.log; exit 1; }
check_prefix_absent

# Reinstallation without an environment file must not create one either.
dpkg -i "$package" >/tmp/upgrade-without-prefix.log 2>&1 || {
    cat /tmp/upgrade-without-prefix.log
    exit 1
}
check_prefix_absent

# A pre-existing optional file survives both a fresh install and an upgrade.
dpkg --purge dhcpy6d >/tmp/purge.log 2>&1 || { cat /tmp/purge.log; exit 1; }
install -d -m 0770 -o dhcpy6d -g dhcpy6d /var/lib/dhcpy6d
printf 'PREFIX_OPT=--prefix\nPREFIX_VAL=2001:db8:1234\n' > "$prefix"
chmod 0600 "$prefix"
cp "$prefix" /tmp/environment-prefix.expected
dpkg -i "$package" >/tmp/install-with-prefix.log 2>&1 || {
    cat /tmp/install-with-prefix.log
    exit 1
}
cmp "$prefix" /tmp/environment-prefix.expected
[ "$(stat -c '%U:%G %a' "$prefix")" = 'root:root 644' ]
dpkg -i "$package" >/tmp/upgrade-with-prefix.log 2>&1 || {
    cat /tmp/upgrade-with-prefix.log
    exit 1
}
cmp "$prefix" /tmp/environment-prefix.expected
[ "$(stat -c '%U:%G %a' "$prefix")" = 'root:root 644' ]

# A link in the service-writable directory must not redirect ownership changes.
printf 'untouched\n' > /tmp/environment-prefix-target
chmod 0600 /tmp/environment-prefix-target
rm "$prefix"
ln -s /tmp/environment-prefix-target "$prefix"
dpkg -i "$package" >/tmp/upgrade-with-prefix-link.log 2>&1 || {
    cat /tmp/upgrade-with-prefix-link.log
    exit 1
}
[ -L "$prefix" ]
[ "$(stat -c '%U:%G %a' /tmp/environment-prefix-target)" = 'root:root 600' ]

touch /var/log/dhcpy6d.log.extra
dpkg --purge dhcpy6d >/tmp/final-purge.log 2>&1 || {
    cat /tmp/final-purge.log
    exit 1
}
[ ! -e "$state" ]
[ ! -e /var/log/dhcpy6d.log ]
[ ! -e /var/log/dhcpy6d.log.extra ]
printf 'Debian fresh install, upgrade, optional-prefix preservation, and purge passed\n'
