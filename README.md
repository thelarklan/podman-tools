# podman-tools

`podman-tools` provides a small, rootless-Podman development environment. The
first public profile is Ubuntu 24.04, pinned to platform-specific image
digests. Images are built and kept locally; this repository does not publish
images or silently pull them while running a development container.

## Requirements

- Bash 4.4 or newer
- Rootless Podman
- Git (for automatic workspace-root detection)
- Python 3.11 or newer and ShellCheck for development and tests

## Quick start

```bash
./podman-tools profiles
./podman-tools image dev-ubuntu24
./podman-tools build dev-ubuntu24
./podman-tools run dev-ubuntu24 -- id
```

Running without a command opens a login Bash shell:

```bash
./podman-tools run dev-ubuntu24
```

The current Git worktree (or the current directory outside Git) is mounted at
the same absolute path and becomes the default working directory. The
entrypoint starts as container-root inside the rootless user namespace only
long enough to initialize a fresh home-volume root, then uses `setpriv` to run
the requested command with the host UID and GID. Its home is stored in a named
volume whose name includes the host UID, so image rebuilds reuse the home while
a UID change selects a new volume without recursively changing ownership of
the old one.

Existing developer configuration is mounted read-only when present:

- `~/.gitconfig`
- `~/.ssh`
- `~/.config/gh`

These mounts can contain SSH keys and GitHub authentication. Read-only access
prevents modification, not disclosure or credential use by code in the
container. Treat the default `run` environment as a trusted interactive
developer environment, and use `--no-host-config` before running untrusted
source. Engine sockets, `.netrc`, and unrelated credentials are never mounted.

## Commands

```text
podman-tools profiles
podman-tools image dev-ubuntu24
podman-tools build dev-ubuntu24 [--platform PLATFORM] [--no-cache]
podman-tools run dev-ubuntu24 [OPTIONS] [-- COMMAND...]
```

`run` accepts repeatable `--env KEY=VALUE` and
`--volume SRC[:DST[:OPTIONS]]`, plus `--workdir`, `--network`, `--name`,
`--no-host-config`, `--keep`, `--tty`, and `--no-tty`. Containers are removed
by default. Interactive runs use host networking unless `--network` overrides
it; non-interactive commands do not.

Host networking shares the host network namespace, including loopback. An
interactive container using the default can therefore reach host-loopback
services such as a local Jenkins controller on `127.0.0.1`. Supply an explicit
private network or `--network none` when that access is not intended.

## Platform pinning

The documented base tag is `ubuntu:24.04`. Builds use the immutable digest for
the selected platform:

| Platform | Digest |
| --- | --- |
| `linux/amd64` | `sha256:1e0a86e57d247923571b75e0aaf48a1449cf8c543d51fb3e07a4a7d7bfa79316` |
| `linux/arm64` | `sha256:95fa486768020359141f1318720f43e7982ef926c792891d984aef9aaf05e7ea` |

`--platform` accepts the canonical platform names and the common `amd64`,
`x86_64`, `arm64`, and `aarch64` aliases.

## Development checks

```bash
bash -n podman-tools images/dev-ubuntu24/entrypoint.sh scripts/check-publication
shellcheck podman-tools images/dev-ubuntu24/entrypoint.sh scripts/check-publication
python3 -m unittest discover
PUBLICATION_DENYLIST="$HOME/.config/thelarklan/publication-denylist.txt" \
  ./scripts/check-publication
git diff --check
```

The optional private denylist must be an owner-readable `0600` regular file.
The scanner compares derived SHA-256 values and never prints forbidden terms.

## Trusted-host verification

Portable tests mock Podman. Before merging an image change, repeat the
following on an AMD64 WSL2 host with rootless Podman:

```bash
./podman-tools build dev-ubuntu24
./podman-tools run dev-ubuntu24 -- id
./podman-tools run dev-ubuntu24 -- sh -c 'test -w "$HOME" && test -w "$PWD"'
./podman-tools run dev-ubuntu24 -- sh -c \
  'test ! -S /var/run/docker.sock && test ! -S "$XDG_RUNTIME_DIR/podman/podman.sock"'
```

Also verify expected read-only developer mounts with `podman inspect`, then
repeat with `--no-host-config` and confirm those mounts are absent.
