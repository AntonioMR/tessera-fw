# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/firmware_version.py: the version file, the identity of a build and the names of
the images."""

import json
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


def information_of(firmware_version, repository, **overrides):
    """The version information of an application of the repository, with the fields given."""
    fields = {
        "image": "application",
        "version": firmware_version.read_version(repository / "VERSION"),
        "identity": firmware_version.read_identity(repository, environment={}),
        "counter": None,
        "release": False,
        "hardware_revision": 0,
        "signing_keys": "none",
    }
    fields.update(overrides)
    return firmware_version.image_information(**fields)


def test_source_of_a_clean_application(firmware_version, checkout):
    commit = git(checkout, "rev-parse", "HEAD").strip()

    source = firmware_version.generated_source(information_of(firmware_version, checkout))

    assert ".image = VERSION_IMAGE_APPLICATION," in source
    assert ".version = 1U,\n\t.subversion = 2U,\n\t.revision = 0U," in source
    assert ".flags = 0U," in source
    assert ".counter = 0x01020000U," in source
    assert f".commit_date = {COMMIT_DATE}U," in source
    assert f".commit = 0x{commit[:8]}U," in source
    assert ".signing_keys = VERSION_SIGNING_KEYS_NONE," in source
    assert '.branch = "master",' in source
    assert "Z_GENERIC_SECTION(.tessera_version_info)" in source


def test_source_of_a_release_with_changes_not_committed(firmware_version, checkout):
    write_version_file(checkout / "VERSION", "VERSION_MAJOR = 1\nVERSION_MINOR = 2\n# changed\n")

    information = information_of(firmware_version, checkout, release=True)
    source = firmware_version.generated_source(information)

    assert ".flags = VERSION_INFO_FLAG_DIRTY | VERSION_INFO_FLAG_RELEASE," in source


def test_mcuboot_carries_its_firmware_version_as_counter(firmware_version, checkout):
    information = information_of(firmware_version, checkout, image="mcuboot_s1", counter=3)
    source = firmware_version.generated_source(information)

    assert ".image = VERSION_IMAGE_MCUBOOT_S1," in source
    assert ".counter = 0x00000003U," in source


def test_mcuboot_without_a_firmware_version_has_counter_zero(firmware_version, checkout):
    information = information_of(firmware_version, checkout, image="mcuboot_s0")

    assert information.counter == 0


def test_source_of_a_build_without_git(firmware_version, tmp_path):
    write_version_file(tmp_path / "VERSION", "VERSION_MINOR = 1\n")

    source = firmware_version.generated_source(information_of(firmware_version, tmp_path))

    assert ".flags = VERSION_INFO_FLAG_NO_COMMIT," in source
    assert ".commit_date = 0U," in source
    assert ".commit = 0x00000000U," in source
    assert '.branch = "",' in source


@pytest.mark.parametrize("verdict", ["development", "production"])
def test_signing_keys_are_the_verdict_of_the_key_check(firmware_version, tmp_path, verdict):
    path = tmp_path / "signing_keys.json"
    path.write_text(f'{{"build_type": "release", "verdict": "{verdict}"}}', encoding="utf-8")

    assert firmware_version.read_signing_keys(path) == verdict


def test_build_without_a_key_check_has_no_signing_keys(firmware_version, tmp_path):
    assert firmware_version.read_signing_keys(None) == "none"
    assert firmware_version.read_signing_keys(tmp_path / "signing_keys.json") == "none"


@pytest.mark.parametrize("text", ['{"verdict": "refused"}', '{"keys": []}', "not json"])
def test_record_of_the_key_check_without_a_key_class_is_refused(firmware_version, tmp_path, text):
    path = tmp_path / "signing_keys.json"
    path.write_text(text, encoding="utf-8")

    with pytest.raises(firmware_version.VersionError):
        firmware_version.read_signing_keys(path)


@pytest.mark.parametrize(
    "overrides", [{"hardware_revision": 8}, {"counter": 1 << 32}, {"counter": -1}]
)
def test_field_out_of_its_range_is_refused(firmware_version, checkout, overrides):
    with pytest.raises(firmware_version.VersionError):
        information_of(firmware_version, checkout, **overrides)


def test_generate_writes_the_source_and_the_record(firmware_version, checkout, tmp_path):
    records = tmp_path / "signing_keys.json"
    records.write_text('{"verdict": "development"}', encoding="utf-8")
    source = tmp_path / "out" / "version_image_info.c"
    record = tmp_path / "out" / "tessera_version.json"

    result = firmware_version.main(
        [
            "generate",
            "--version-file", str(checkout / "VERSION"),
            "--repository", str(checkout),
            "--image", "application",
            "--release",
            "--hardware-revision", "1",
            "--signing-keys-record", str(records),
            "--source", str(source),
            "--record", str(record),
        ]
    )  # fmt: skip

    assert result == 0
    assert ".signing_keys = VERSION_SIGNING_KEYS_DEVELOPMENT," in source.read_text()
    content = firmware_version.json.loads(record.read_text())
    assert content["image"] == "application"
    assert (content["version"], content["subversion"], content["revision"]) == (1, 2, 0)
    assert content["counter"] == 0x01020000
    assert content["release"] is True
    assert content["hardware_revision"] == 1
    assert content["signing_keys"] == "development"
    assert content["commit"] == git(checkout, "rev-parse", "HEAD").strip()
    assert content["branch"] == "master"
    assert content["dirty"] is False


def test_unchanged_source_is_not_written_again(firmware_version, tmp_path):
    path = tmp_path / "version_image_info.c"
    firmware_version.write_if_changed(path, "same\n")
    os.utime(path, (1, 1))

    firmware_version.write_if_changed(path, "same\n")
    assert path.stat().st_mtime == 1

    firmware_version.write_if_changed(path, "other\n")
    assert path.read_text() == "other\n"


def test_generate_fails_on_a_wrong_record_of_the_key_check(firmware_version, checkout, tmp_path):
    records = tmp_path / "signing_keys.json"
    records.write_text('{"verdict": "refused"}', encoding="utf-8")

    result = firmware_version.main(
        [
            "generate",
            "--version-file", str(checkout / "VERSION"),
            "--repository", str(checkout),
            "--image", "application",
            "--hardware-revision", "0",
            "--signing-keys-record", str(records),
            "--source", str(tmp_path / "version_image_info.c"),
            "--record", str(tmp_path / "tessera_version.json"),
        ]
    )  # fmt: skip

    assert result == 1


# Record of the version information of an application, as the generate command writes it
APPLICATION_RECORD = {
    "image": "application",
    "version": 0,
    "subversion": 1,
    "revision": 2,
    "tweak": 0,
    "counter": 0x00010002,
    "release": False,
    "hardware_revision": 0,
    "signing_keys": "development",
    "commit": "abcdef12" + "0" * 32,
    "commit_date": COMMIT_DATE,
    "branch": "master",
    "dirty": False,
}
# Files of a sysbuild build that the named copies take
APPLICATION_BUILD_FILES = (
    "app/zephyr/zephyr.signed.bin",
    "dfu_application.zip",
    "merged_tessera_nrf52840.hex",
    "app_provision.hex",
)
MCUBOOT_BUILD_FILES = (
    "signed_by_mcuboot_and_b0_mcuboot.bin",
    "signed_by_mcuboot_and_b0_mcuboot_s1_variant.bin",
    "dfu_mcuboot.zip",
)


def write_build(directory: Path, mcuboot: bool = True, **fields) -> Path:
    """A sysbuild build directory with the records of the version information and the files that
    the named copies take; the fields given change the records."""
    record = dict(APPLICATION_RECORD, **fields)
    files = list(APPLICATION_BUILD_FILES)
    (directory / "app" / "zephyr").mkdir(parents=True)
    (directory / "app" / "zephyr" / "tessera_version.json").write_text(json.dumps(record))
    if mcuboot:
        (directory / "mcuboot" / "zephyr").mkdir(parents=True)
        mcuboot_record = dict(record, image="mcuboot_s0", counter=3)
        (directory / "mcuboot" / "zephyr" / "tessera_version.json").write_text(
            json.dumps(mcuboot_record)
        )
        files += MCUBOOT_BUILD_FILES
    for name in files:
        (directory / name).write_bytes(name.encode())
    return directory


@pytest.mark.parametrize(
    "fields, name",
    [
        ({}, "tessera_master_0.1.2_261225_abcdef12_debug"),
        ({"release": True, "dirty": True}, "tessera_master_0.1.2_261225_abcdef12_release_dirty"),
        ({"branch": ""}, "tessera_detached_0.1.2_261225_abcdef12_debug"),
        ({"commit": None, "commit_date": 0, "branch": ""}, "tessera_0.1.2_debug"),
    ],
)
def test_development_name_of_an_application(firmware_version, fields, name):
    record = dict(APPLICATION_RECORD, **fields)

    assert firmware_version.image_name("tessera", record, False, None) == name


def test_development_name_of_mcuboot_carries_its_version(firmware_version):
    record = dict(APPLICATION_RECORD, release=True)

    name = firmware_version.image_name("tessera_mcuboot", record, False, 3)

    assert name == "tessera_mcuboot_master_0.1.2_b3_261225_abcdef12_release"


def test_official_names_have_no_branch_and_no_build_type(firmware_version):
    record = dict(APPLICATION_RECORD, release=True, branch="")

    assert firmware_version.image_name("tessera", record, True, None) == (
        "tessera_v0.1.2_261225_abcdef12"
    )
    assert firmware_version.image_name("tessera_mcuboot", record, True, 3) == (
        "tessera_mcuboot_v0.1.2_b3_261225_abcdef12"
    )


@pytest.mark.parametrize("fields", [{"dirty": True}, {"commit": None, "commit_date": 0}])
def test_official_name_needs_a_clean_commit(firmware_version, fields):
    record = dict(APPLICATION_RECORD, **fields)

    with pytest.raises(firmware_version.VersionError, match="clean commit"):
        firmware_version.image_name("tessera", record, True, None)


def test_images_are_copied_under_their_names(firmware_version, tmp_path):
    build = write_build(tmp_path / "build")
    output = build / "images"
    output.mkdir()
    (output / "stale.bin").write_bytes(b"old")

    copies = firmware_version.name_images(build, output)

    assert sorted(copy.name for copy in copies) == sorted(
        [
            "tessera_master_0.1.2_261225_abcdef12_debug.bin",
            "tessera_master_0.1.2_261225_abcdef12_debug.zip",
            "tessera_master_0.1.2_261225_abcdef12_debug_merged.hex",
            "tessera_master_0.1.2_261225_abcdef12_debug_provision.hex",
            "tessera_mcuboot_master_0.1.2_b3_261225_abcdef12_debug_s0.bin",
            "tessera_mcuboot_master_0.1.2_b3_261225_abcdef12_debug_s1.bin",
            "tessera_mcuboot_master_0.1.2_b3_261225_abcdef12_debug.zip",
        ]
    )
    assert not (output / "stale.bin").exists()
    assert (output / "tessera_master_0.1.2_261225_abcdef12_debug.bin").read_bytes() == (
        b"app/zephyr/zephyr.signed.bin"
    )


def test_build_without_mcuboot_gives_the_application_only(firmware_version, tmp_path):
    build = write_build(tmp_path / "build", mcuboot=False)

    copies = firmware_version.name_images(build, build / "images")

    assert len(copies) == len(APPLICATION_BUILD_FILES)
    assert all(copy.name.startswith("tessera_master_") for copy in copies)


def test_several_merged_images_are_refused(firmware_version, tmp_path):
    build = write_build(tmp_path / "build")
    (build / "merged_other.hex").write_bytes(b"other")

    with pytest.raises(firmware_version.VersionError, match="several files"):
        firmware_version.name_images(build, build / "images")


def test_name_images_writes_into_images_of_the_build(firmware_version, tmp_path, capsys):
    build = write_build(tmp_path / "build", release=True)

    result = firmware_version.main(["name-images", "--build-directory", str(build)])

    assert result == 0
    assert (build / "images" / "tessera_master_0.1.2_261225_abcdef12_release.bin").is_file()
    assert "tessera_mcuboot_master_0.1.2_b3_" in capsys.readouterr().out


def test_name_images_fails_without_a_record(firmware_version, tmp_path, capsys):
    result = firmware_version.main(["name-images", "--build-directory", str(tmp_path)])

    assert result == 1
    assert "no record" in capsys.readouterr().err
