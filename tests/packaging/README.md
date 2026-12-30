# Debian package installation checks

Run in a disposable Linux Docker container. Build a Debian package first, then:

```sh
docker build -t dhcpy6d-packaging-check -f tests/packaging/Dockerfile .
package="$(readlink -f ../dhcpy6d_$(dpkg-parsechangelog -SVersion)_all.deb)"
docker run --rm --network none \
  --mount "type=bind,src=$PWD,dst=/src,readonly" \
  --mount "type=bind,src=$package,dst=/tmp/package.deb,readonly" \
  dhcpy6d-packaging-check sh /src/tests/packaging/check-install.sh /tmp/package.deb
```

The test performs fresh installation and upgrade checks both with and without
an existing optional `environment-prefix` file, verifies its contents and
permissions are preserved, checks that a symlink cannot redirect ownership
changes, and confirms purge removes package state and logs. It does not require
or start `dhcpcd`.
