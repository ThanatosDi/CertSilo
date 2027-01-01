"""scripts/version.sh, in a temporary repository."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "scripts" / "version.sh"

pytestmark = pytest.mark.skipif(
    not SCRIPT.exists() or shutil.which("git") is None, reason="needs the whole repository and git"
)


@pytest.fixture
def repo(tmp_path):
    env = os.environ | {
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CEILING_DIRECTORIES": str(tmp_path.parent),
        **{f"GIT_{who}_NAME": "test" for who in ("AUTHOR", "COMMITTER")},
        **{f"GIT_{who}_EMAIL": "test@example.com" for who in ("AUTHOR", "COMMITTER")},
    }

    def run(*command: str) -> str:
        return subprocess.run(
            command, cwd=tmp_path, env=env, check=True, capture_output=True, text=True
        ).stdout.strip()

    return run


def _commit(repo) -> str:
    repo("git", "commit", "-q", "--allow-empty", "-m", "x")
    return repo("git", "rev-parse", "--short", "HEAD")


def test_outside_of_a_repository(repo):
    assert repo("sh", str(SCRIPT)) == ""


@pytest.mark.parametrize("branch", ["dev", "main"])
@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        (["v1.0.0-rc.9", "v1.0.0-rc.10"], "v1.0.0-rc.11"),
        (["v1.0.0-rc.1", "v1.0.0"], "v1.0.1-rc.1"),
        # Other formats cannot be counted up.
        (["v1.0.0-rc.1", "v1.0.0-rc.2a", "v1.1.0-beta.1", "v1.2"], "v1.0.0-rc.2"),
        (["v1.1.0-beta.1"], None),
        ([], None),
    ],
)
def test_next_version(repo, branch, tags, expected):
    repo("git", "init", "-q", "-b", branch)
    _commit(repo)
    for tag in tags:
        repo("git", "tag", tag)
    commit = _commit(repo)
    assert repo("sh", str(SCRIPT)) == (expected or f"{branch}+{commit}")


def test_other_commits(repo):
    repo("git", "init", "-q", "-b", "feat/x")
    commit = _commit(repo)
    assert repo("sh", str(SCRIPT)) == f"feat/x+{commit}"
    repo("git", "checkout", "-q", "--detach")
    assert repo("sh", str(SCRIPT)) == commit
    repo("git", "tag", "v1.0.0-rc.1")
    repo("git", "tag", "v1.0.0")
    assert repo("sh", str(SCRIPT)) == "v1.0.0"
