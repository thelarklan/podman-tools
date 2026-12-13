from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


REPOSITORY = Path(__file__).resolve().parents[1]
ENTRYPOINT = REPOSITORY / "images" / "dev-ubuntu24" / "entrypoint.sh"


class EntrypointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.fake_bin = root / "bin"
        self.fake_bin.mkdir()
        self.log = root / "commands.log"
        self.environment = os.environ.copy()
        self.environment.update(
            {
                "PATH": f"{self.fake_bin}:/usr/bin:/bin",
                "COMMAND_LOG": str(self.log),
            }
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _script(self, name: str, content: str) -> None:
        path = self.fake_bin / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def _fake_identity(self, uid: int, gid: int) -> None:
        self._script(
            "id",
            f"""#!/usr/bin/env bash
case "${{1:-}}" in
  -u) printf '%s\n' {uid} ;;
  -g) printf '%s\n' {gid} ;;
  *) exit 2 ;;
esac
""",
        )

    def invoke(self, expected_uid: str, expected_gid: str, *command: str) -> subprocess.CompletedProcess[str]:
        environment = self.environment.copy()
        environment.update(
            {
                "PODMAN_TOOLS_HOST_UID": expected_uid,
                "PODMAN_TOOLS_HOST_GID": expected_gid,
            }
        )
        return subprocess.run(
            [str(ENTRYPOINT), *command],
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_matching_nonroot_identity_executes_directly(self) -> None:
        self._fake_identity(1001, 1002)
        result = self.invoke("1001", "1002", "/usr/bin/printf", "ready")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "ready")

    def test_mismatched_nonroot_identity_fails(self) -> None:
        self._fake_identity(1001, 1002)
        result = self.invoke("2001", "2002", "/usr/bin/true")
        self.assertEqual(result.returncode, 70)
        self.assertIn("does not match requested host identity", result.stderr)

    def test_root_identity_is_remapped_and_privileges_are_dropped(self) -> None:
        self._fake_identity(0, 0)
        for command in ("groupmod", "usermod", "chown"):
            self._script(
                command,
                """#!/usr/bin/env bash
printf '%s %s\n' "${0##*/}" "$*" >>"$COMMAND_LOG"
""",
            )
        self._script(
            "setpriv",
            """#!/usr/bin/env bash
printf 'setpriv %s\n' "$*" >>"$COMMAND_LOG"
while [[ $# -gt 0 && "$1" != -- ]]; do shift; done
[[ $# -eq 0 ]] || shift
exec "$@"
""",
        )

        result = self.invoke("1001", "1002", "/usr/bin/printf", "mapped")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "mapped")
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("groupmod --gid 1002 dev", log)
        self.assertIn("usermod --uid 1001 --gid 1002 --home /home/dev dev", log)
        self.assertIn("chown 1001:1002 /home/dev", log)
        self.assertIn("--reuid=1001", log)
        self.assertNotIn("chown -R", log)

    def test_root_host_remains_root_without_mapping(self) -> None:
        self._fake_identity(0, 0)
        result = self.invoke("0", "0", "/usr/bin/printf", "root")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "root")
        self.assertFalse(self.log.exists())

    def test_invalid_identity_is_rejected(self) -> None:
        self._fake_identity(0, 0)
        result = self.invoke("not-a-uid", "1001", "/usr/bin/true")
        self.assertEqual(result.returncode, 64)
        self.assertEqual(result.stderr, "invalid host UID\n")


if __name__ == "__main__":
    unittest.main()
