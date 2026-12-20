# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/firmware_version.py: the version file and the identity of a build."""

import os
import subprocess
from pathlib import Path

import pytest

# Committer date of the commits of the test repositories: 2026-12-25 10:00:00 UTC
COMMIT_DATE = 1798192800


def git(directory: Path, *arguments: str) -> str:
    """Run git in a directory of the tests, with a fixed author and committer date; its output."""
    environment = {
        **os.environ,
        "GIT_AUTHOR_DATE": f"@{COMMIT_DATE} +0000",
        "GIT_COMMITTER_DATE": f"@{COMMIT_DATE} +0000",
    }
    return subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *arguments],
        cwd=directory,
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    ).stdout


@pytest.fixture
def checkout(tmp_path) -> Path:
    """A git working tree on branch master with one commit that holds a version file."""
    directory = tmp_path / "checkout"
    directory.mkdir()
    git(directory, "init", "-q", "-b", "master")
    write_version_file(directory / "VERSION", "VERSION_MAJOR = 1\nVERSION_MINOR = 2\n")
    git(directory, "add", "VERSION")
    git(directory, "commit", "-q", "-m", "first")
    return directory


def write_version_file(path: Path, text: str) -> Path:
    """A version file with the text; the fields that the text leaves out are 0."""
    for key in ("VERSION_MAJOR", "VERSION_MINOR", "PATCHLEVEL", "VERSION_TWEAK"):
        if f"{key} = " not in text:
            text += f"{key} = 0\n"
    path.write_text(text, encoding="utf-8")
    return path


def test_the_version_file_of_the_repository_is_valid(firmware_version):
    version = firmware_version.read_version()

    assert version.version <= firmware_version.VERSION_MAXIMUM
    assert version.subversion <= firmware_version.SUBVERSION_MAXIMUM


def test_version_file_is_read_as_zephyr_reads_it(firmware_version, tmp_path):
    path = write_version_file(
        tmp_path / "VERSION",
        "# VERSION_MAJOR is the version, never read from a comment\n"
        "VERSION_MAJOR = 3\nVERSION_MINOR = 4\nPATCHLEVEL = 5\nVERSION_TWEAK = 6\n"
        "EXTRAVERSION =\n",
    )

    version = firmware_version.read_version(path)

    assert version == firmware_version.Version(version=3, subversion=4, revision=5, tweak=6)
    assert version.text() == "3.4.5"


def test_version_and_subversion_fit_two_decimal_digits(firmware_version, tmp_path):
    path = write_version_file(tmp_path / "VERSION", "VERSION_MAJOR = 99\nVERSION_MINOR = 99\n")

    assert firmware_version.read_version(path).device_release() == 0x9999


@pytest.mark.parametrize(
    "text, key",
    [
        ("VERSION_MAJOR = 100\n", "VERSION_MAJOR"),
        ("VERSION_MINOR = 100\n", "VERSION_MINOR"),
        ("PATCHLEVEL = 256\n", "PATCHLEVEL"),
        ("VERSION_TWEAK = 256\n", "VERSION_TWEAK"),
    ],
)
def test_field_above_its_maximum_is_refused(firmware_version, tmp_path, text, key):
    path = write_version_file(tmp_path / "VERSION", text)

    with pytest.raises(firmware_version.VersionError, match=key):
        firmware_version.read_version(path)


def test_missing_field_is_refused(firmware_version, tmp_path):
    path = tmp_path / "VERSION"
    path.write_text("VERSION_MINOR = 1\nPATCHLEVEL = 0\nVERSION_TWEAK = 0\n", encoding="utf-8")

    with pytest.raises(firmware_version.VersionError, match="no VERSION_MAJOR"):
        firmware_version.read_version(path)


def test_empty_field_is_refused(firmware_version, tmp_path):
    path = write_version_file(tmp_path / "VERSION", "VERSION_MAJOR = \nVERSION_MINOR = 1\n")

    with pytest.raises(firmware_version.VersionError, match="no VERSION_MAJOR"):
        firmware_version.read_version(path)


def test_missing_version_file_is_refused(firmware_version, tmp_path):
    with pytest.raises(firmware_version.VersionError):
        firmware_version.read_version(tmp_path / "VERSION")


def test_security_counter_is_derived_as_imgtool_derives_it(firmware_version):
    version = firmware_version.Version(version=1, subversion=2, revision=3, tweak=4)

    assert version.security_counter() == 0x01020003


@pytest.mark.parametrize(
    "version, subversion, release", [(0, 1, 0x0001), (1, 2, 0x0102), (12, 34, 0x1234)]
)
def test_device_release_is_binary_coded_decimal(firmware_version, version, subversion, release):
    value = firmware_version.Version(version=version, subversion=subversion, revision=7, tweak=0)

    assert value.device_release() == release


def test_identity_of_a_clean_checkout(firmware_version, checkout):
    commit = git(checkout, "rev-parse", "HEAD").strip()

    identity = firmware_version.read_identity(checkout, environment={})

    assert identity.commit == commit
    assert identity.commit_prefix() == commit[:8]
    assert identity.commit_word() == int(commit[:8], 16)
    assert identity.commit_date == COMMIT_DATE
    assert str(identity.commit_day()) == "2026-12-25"
    assert identity.branch == "master"
    assert not identity.dirty


def test_change_not_committed_makes_the_build_dirty(firmware_version, checkout):
    write_version_file(checkout / "VERSION", "VERSION_MAJOR = 1\nVERSION_MINOR = 3\n")

    assert firmware_version.read_identity(checkout, environment={}).dirty


def test_staged_change_makes_the_build_dirty(firmware_version, checkout):
    (checkout / "new.c").write_text("int x;\n", encoding="utf-8")
    git(checkout, "add", "new.c")

    assert firmware_version.read_identity(checkout, environment={}).dirty


def test_untracked_file_leaves_the_build_clean(firmware_version, checkout):
    (checkout / "notes.txt").write_text("notes\n", encoding="utf-8")

    assert not firmware_version.read_identity(checkout, environment={}).dirty


def test_branch_name_is_sanitized(firmware_version, checkout):
    git(checkout, "checkout", "-q", "-b", "feature/new+key")

    assert firmware_version.read_identity(checkout, environment={}).branch == "feature-new-key"


def test_long_branch_name_fits_the_version_information(firmware_version, checkout):
    git(checkout, "checkout", "-q", "-b", "b" * 40)

    branch = firmware_version.read_identity(checkout, environment={}).branch

    assert branch == "b" * (firmware_version.BRANCH_SIZE - 1)


def test_detached_head_has_no_branch(firmware_version, checkout):
    git(checkout, "checkout", "-q", "--detach")

    identity = firmware_version.read_identity(checkout, environment={})

    assert identity.branch == ""
    assert identity.commit is not None


def test_branch_of_the_environment_wins(firmware_version, checkout):
    environment = {firmware_version.BRANCH_ENVIRONMENT: "pull/7"}

    assert firmware_version.read_identity(checkout, environment).branch == "pull-7"


def test_empty_branch_of_the_environment_gives_no_branch(firmware_version, checkout):
    environment = {firmware_version.BRANCH_ENVIRONMENT: ""}

    assert firmware_version.read_identity(checkout, environment).branch == ""


def test_shallow_clone_has_the_whole_identity(firmware_version, checkout, tmp_path):
    (checkout / "second.txt").write_text("second\n", encoding="utf-8")
    git(checkout, "add", "second.txt")
    git(checkout, "commit", "-q", "-m", "second")
    commit = git(checkout, "rev-parse", "HEAD").strip()
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", "--depth", "1", f"file://{checkout}", str(clone))

    identity = firmware_version.read_identity(clone, environment={})

    assert identity.commit == commit
    assert identity.commit_date == COMMIT_DATE
    assert identity.branch == "master"
    assert not identity.dirty


def test_directory_without_git_has_no_commit(firmware_version, tmp_path):
    identity = firmware_version.read_identity(tmp_path, environment={})

    assert identity == firmware_version.Identity(commit=None, commit_date=0, branch="", dirty=False)
    assert identity.commit_word() == 0
    assert identity.commit_day() is None


def test_source_archive_inside_another_working_tree_has_no_commit(firmware_version, checkout):
    archive = checkout / "archive"
    archive.mkdir()

    assert firmware_version.read_identity(archive, environment={}).commit is None


def test_show_describes_the_build(firmware_version, checkout, capsys):
    result = firmware_version.main(
        ["show", "--repository", str(checkout), "--version-file", str(checkout / "VERSION")]
    )

    output = capsys.readouterr().out
    assert result == 0
    assert "version 1.2.0 (security counter 0x01020000, USB device release 0x0102)" in output
    assert "of 2026-12-25, branch master, no changes" in output


def test_show_fails_without_a_version_file(firmware_version, tmp_path, capsys):
    result = firmware_version.main(["show", "--version-file", str(tmp_path / "VERSION")])

    assert result == 1
    assert "firmware_version:" in capsys.readouterr().err
