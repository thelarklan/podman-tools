from __future__ import annotations

import os
import pty
import subprocess
import tempfile
import unittest
from pathlib import Path


REPOSITORY = Path(__file__).resolve().parents[1]
CLI = REPOSITORY / "podman-tools"
IMAGE = "localhost/podman-tools:dev-ubuntu24-local"


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.fake_bin = root / "bin"
        self.fake_bin.mkdir()
        self.home = root / "home"
        self.home.mkdir()
        self.workspace = root / "workspace"
        self.workspace.mkdir()
        self.log = root / "podman.log"

        self._script(
            "podman",
            """#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == image && "${2:-}" == exists ]]; then
    exit "${FAKE_IMAGE_STATUS:-0}"
fi
: >"$PODMAN_LOG"
printf '%s\n' "$@" >>"$PODMAN_LOG"
""",
        )
        self._script(
            "git",
            """#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == rev-parse && "${2:-}" == --show-toplevel && -n "${FAKE_GIT_ROOT:-}" ]]; then
    printf '%s\n' "$FAKE_GIT_ROOT"
    exit 0
fi
exit 1
""",
        )
        self._script(
            "id",
            """#!/usr/bin/env bash
case "${1:-}" in
  -u) printf '%s\n' "${FAKE_UID:?}" ;;
  -g) printf '%s\n' "${FAKE_GID:?}" ;;
  *) exit 2 ;;
esac
""",
        )
        self.environment = os.environ.copy()
        self.environment.update(
            {
                "PATH": f"{self.fake_bin}:/usr/bin:/bin",
                "HOME": str(self.home),
                "PODMAN_LOG": str(self.log),
                "PODMAN_TOOLS_PODMAN": "podman",
                "FAKE_GIT_ROOT": str(self.workspace),
                "FAKE_UID": str(os.getuid()),
                "FAKE_GID": str(os.getgid()),
            }
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _script(self, name: str, content: str) -> None:
        path = self.fake_bin / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def invoke(self, *arguments: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(CLI), *arguments],
            cwd=cwd or self.workspace,
            env=self.environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def podman_arguments(self) -> list[str]:
        return self.log.read_text(encoding="utf-8").splitlines()

    def test_profiles_and_image_are_side_effect_free(self) -> None:
        profiles = self.invoke("profiles")
        image = self.invoke("image", "dev-ubuntu24")
        self.assertEqual(profiles.returncode, 0, profiles.stderr)
        self.assertEqual(profiles.stdout, "dev-ubuntu24\n")
        self.assertEqual(image.returncode, 0, image.stderr)
        self.assertEqual(image.stdout, f"{IMAGE}\n")
        self.assertFalse(self.log.exists())

    def test_build_resolves_amd64_digest_and_no_cache(self) -> None:
        result = self.invoke("build", "dev-ubuntu24", "--platform", "x86_64", "--no-cache")
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.podman_arguments()
        self.assertEqual(arguments[0:3], ["build", "--platform", "linux/amd64"])
        self.assertIn(
            "UBUNTU_BASE=ubuntu@sha256:1e0a86e57d247923571b75e0aaf48a1449cf8c543d51fb3e07a4a7d7bfa79316",
            arguments,
        )
        self.assertIn("UBUNTU_BASE_TAG=ubuntu:24.04", arguments)
        self.assertIn("--no-cache", arguments)
        self.assertEqual(arguments[-1], str(REPOSITORY))

    def test_build_resolves_arm64_digest(self) -> None:
        result = self.invoke("build", "dev-ubuntu24", "--platform", "linux/arm64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "UBUNTU_BASE=ubuntu@sha256:95fa486768020359141f1318720f43e7982ef926c792891d984aef9aaf05e7ea",
            self.podman_arguments(),
        )

    def test_containerfile_has_no_mutable_base_fallback(self) -> None:
        content = (REPOSITORY / "images" / "dev-ubuntu24" / "Containerfile").read_text(
            encoding="utf-8"
        )
        self.assertIn("ARG UBUNTU_BASE\nFROM ${UBUNTU_BASE}", content)
        self.assertNotIn("ARG UBUNTU_BASE=", content)
        self.assertNotIn("FROM ubuntu:", content)
        self.assertIn("groupmod --new-name dev ubuntu", content)
        self.assertIn("usermod --login dev", content)
        self.assertNotIn("groupadd --gid 1000 dev", content)

    def test_missing_image_prints_exact_build_command(self) -> None:
        self.environment["FAKE_IMAGE_STATUS"] = "1"
        result = self.invoke("run", "dev-ubuntu24", "--", "true")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(
            result.stderr,
            f"podman-tools: missing local image {IMAGE}; build it with: "
            "podman-tools build dev-ubuntu24\n",
        )

    def test_noninteractive_run_constructs_scoped_defaults(self) -> None:
        result = self.invoke("run", "dev-ubuntu24", "--no-tty", "--", "printf", "ok")
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.podman_arguments()
        self.assertEqual(arguments[0], "run")
        self.assertIn("--pull=never", arguments)
        self.assertIn("--userns=keep-id", arguments)
        user_index = arguments.index("--user")
        self.assertEqual(arguments[user_index + 1], "0:0")
        self.assertIn("--passwd=false", arguments)
        self.assertIn("--security-opt=no-new-privileges", arguments)
        self.assertIn("--rm", arguments)
        self.assertNotIn("--network", arguments)
        self.assertNotIn("--tty", arguments)
        self.assertIn(f"podman-tools-home-dev-ubuntu24-uid{os.getuid()}:/home/dev", arguments)
        self.assertIn(f"{self.workspace}:{self.workspace}", arguments)
        self.assertEqual(arguments[-3:], [IMAGE, "printf", "ok"])
        self.assertNotIn("/var/run/docker.sock", "\n".join(arguments))
        self.assertNotIn("podman.sock", "\n".join(arguments))
        self.assertNotIn(".netrc", "\n".join(arguments))

    def test_no_command_opens_login_shell_on_host_network(self) -> None:
        result = self.invoke("run", "dev-ubuntu24", "--no-tty")
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.podman_arguments()
        network_index = arguments.index("--network")
        self.assertEqual(arguments[network_index + 1], "host")
        self.assertEqual(arguments[-3:], [IMAGE, "bash", "--login"])

    def test_automatic_tty_selection_uses_interactive_host_network(self) -> None:
        master, slave = pty.openpty()
        try:
            result = subprocess.run(
                [str(CLI), "run", "dev-ubuntu24", "--", "true"],
                cwd=self.workspace,
                env=self.environment,
                stdin=slave,
                stdout=slave,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.podman_arguments()
        self.assertIn("--interactive", arguments)
        self.assertIn("--tty", arguments)
        network_index = arguments.index("--network")
        self.assertEqual(arguments[network_index + 1], "host")

    def test_changed_host_uid_selects_a_new_home_without_removing_old_one(self) -> None:
        self.environment["FAKE_UID"] = "1001"
        first = self.invoke("run", "dev-ubuntu24", "--no-tty", "--", "true")
        self.assertEqual(first.returncode, 0, first.stderr)
        first_arguments = self.podman_arguments()
        self.assertIn("podman-tools-home-dev-ubuntu24-uid1001:/home/dev", first_arguments)

        self.environment["FAKE_UID"] = "2001"
        second = self.invoke("run", "dev-ubuntu24", "--no-tty", "--", "true")
        self.assertEqual(second.returncode, 0, second.stderr)
        second_arguments = self.podman_arguments()
        self.assertIn("podman-tools-home-dev-ubuntu24-uid2001:/home/dev", second_arguments)
        self.assertNotIn("podman-tools-home-dev-ubuntu24-uid1001:/home/dev", second_arguments)
        self.assertEqual(second_arguments[0], "run")

    def test_all_explicit_options_are_forwarded(self) -> None:
        result = self.invoke(
            "run",
            "dev-ubuntu24",
            "--env",
            "ONE=1",
            "-e",
            "TWO=2",
            "--volume",
            "/source:/target:ro",
            "--workdir",
            "/target",
            "--network",
            "private-net",
            "--name",
            "kept",
            "--no-host-config",
            "--keep",
            "--tty",
            "--",
            "echo",
            "done",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.podman_arguments()
        self.assertNotIn("--rm", arguments)
        self.assertIn("--interactive", arguments)
        self.assertIn("--tty", arguments)
        self.assertIn("ONE=1", arguments)
        self.assertIn("TWO=2", arguments)
        self.assertIn("/source:/target:ro", arguments)
        self.assertIn("private-net", arguments)
        self.assertIn("kept", arguments)
        self.assertNotIn(str(self.home / ".gitconfig"), "\n".join(arguments))

    def test_existing_host_configuration_is_read_only(self) -> None:
        (self.home / ".gitconfig").write_text("[user]\n", encoding="utf-8")
        (self.home / ".ssh").mkdir()
        (self.home / ".config" / "gh").mkdir(parents=True)
        result = self.invoke("run", "dev-ubuntu24", "--no-tty", "--", "true")
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.podman_arguments()
        self.assertIn(f"{self.home}/.gitconfig:/home/dev/.gitconfig:ro", arguments)
        self.assertIn(f"{self.home}/.ssh:/home/dev/.ssh:ro", arguments)
        self.assertIn(f"{self.home}/.config/gh:/home/dev/.config/gh:ro", arguments)

    def test_current_directory_is_used_outside_git(self) -> None:
        self.environment.pop("FAKE_GIT_ROOT")
        result = self.invoke("run", "dev-ubuntu24", "--no-tty", "--", "true")
        self.assertEqual(result.returncode, 0, result.stderr)
        arguments = self.podman_arguments()
        self.assertIn(f"{self.workspace}:{self.workspace}", arguments)

    def test_invalid_options_and_profiles_fail(self) -> None:
        cases = (
            ("image", "unknown"),
            ("build", "dev-ubuntu24", "--platform", "s390x"),
            ("run", "dev-ubuntu24", "--env", "INVALID"),
            ("run", "dev-ubuntu24", "--bogus"),
        )
        for arguments in cases:
            with self.subTest(arguments=arguments):
                result = self.invoke(*arguments)
                self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
