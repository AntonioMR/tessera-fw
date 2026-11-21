# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/check_definition_comments.py."""

import pytest

HEADER_PATH = "include/tessera/power.h"
SOURCE_PATH = "lib/platform/power/power.c"
CHANNELS_PATH = "lib/platform/power/power_channels.c"

HEADER = """\
/**
 * @file
 * @brief Power service: public interface.
 */

#ifdef __cplusplus
extern "C" {
#endif

/** Handler of a power event. */
typedef void (*power_handler_t)(int event);

/** Operations of a power backend. */
struct power_backend {
\t/** Read the power source. */
\tint (*read)(int *source);
};

/**
 * @brief Read the power source.
 *
 * The source is read from the VBUS detection.
 *
 * @param[out] source Power source.
 *
 * @retval 0  Success.
 * @retval <0 Error of the VBUS detection.
 */
int power_read(int *source);

/** @brief Reset the power service. */
void power_reset(int force,
\t\t const char *reason);

/** Power source and charger state. Published by the power service only. */
ZBUS_CHAN_DECLARE(power_state_channel);

#ifdef __cplusplus
}
#endif
"""

READ_COMMENT = """\
/**
 * @brief Read the power source.
 *
 * The source is read from the VBUS detection.
 *
 * @param[out] source Power source.
 *
 * @retval 0  Success.
 * @retval <0 Error of the VBUS detection.
 */
"""

READ_BODY = """\
int power_read(int *source)
{
\t*source = 0;
\treturn 0;
}
"""

RESET_DEFINITION = """\
/**
 * @brief Reset the power service.
 */
void power_reset(int force,
\t\t const char *reason)
{
}
"""

SOURCE = (
    '#include <tessera/power.h>\n\n'
    + READ_COMMENT
    + READ_BODY
    + "\n"
    + RESET_DEFINITION
    + """
/**
 * @brief Static helper, declared nowhere else.
 *
 * @return 1.
 */
static int power_helper(void)
{
\treturn 1;
}
"""
)

SUPPRESSION = (
    "/* codechecker_suppress [clang-diagnostic-reserved-identifier] D-3: Zephyr zbus macro */\n"
)
CHANNEL_DEFINITION = """\
ZBUS_CHAN_DEFINE(power_state_channel, struct power_state_message, NULL, NULL,
\t\t ZBUS_OBSERVERS_EMPTY, ZBUS_MSG_INIT(0));
"""
CHANNELS = (
    "/** Power source and charger state. Published by the power service only. */\n"
    + SUPPRESSION
    + CHANNEL_DEFINITION
)


@pytest.fixture
def repository(definition_comments, tmp_path, monkeypatch):
    """A repository in tmp_path with the power service. Returns a function that writes or
    replaces files, then runs the check with the given arguments."""
    root = tmp_path / "firmware"
    monkeypatch.setattr(definition_comments, "REPOSITORY_ROOT", root)
    files = {HEADER_PATH: HEADER, SOURCE_PATH: SOURCE, CHANNELS_PATH: CHANNELS}

    def check(changes=None, arguments=()):
        for relative_path, content in {**files, **(changes or {})}.items():
            path = root / relative_path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return definition_comments.main(
            [
                argument if argument.startswith("-") else str(root / argument)
                for argument in arguments
            ]
        )

    check.root = root
    return check


def test_identical_comments_are_accepted(repository):
    assert repository() == 0


@pytest.mark.parametrize(
    "original, changed",
    [
        ("@brief Read the power source.", "@brief Read the source."),
        ("The source is read from the VBUS detection.", "The source comes from VBUS."),
        ("@param[out] source Power source.", "@param[out] source Source."),
        ("@retval <0 Error of the VBUS detection.", "@retval <0 Error."),
    ],
)
def test_a_different_comment_is_rejected(repository, original, changed, capsys):
    source = SOURCE.replace(original, changed, 1)
    assert repository({SOURCE_PATH: source}) == 1
    error = capsys.readouterr().err
    assert f"{SOURCE_PATH}:" in error
    assert f"comment of 'power_read' differs from its declaration at {HEADER_PATH}:" in error
    assert f"-{original}" in error
    assert f"+{changed}" in error


def test_the_layout_of_the_comment_does_not_matter(repository):
    # The header has a one-line comment for power_reset(), the source a block comment.
    assert repository() == 0


@pytest.mark.parametrize(
    "notes",
    [
        " *\n * @internal\n * Reads the GPIO of VBUS.\n * @endinternal\n",
        " *\n * @internal\n * Reads the GPIO of VBUS, until the end of the comment.\n",
    ],
)
def test_implementation_notes_are_ignored(repository, notes):
    comment = READ_COMMENT.replace(" */\n", notes + " */\n")
    assert repository({SOURCE_PATH: SOURCE.replace(READ_COMMENT, comment)}) == 0


def test_a_definition_without_comment_is_rejected(repository, capsys):
    assert repository({SOURCE_PATH: SOURCE.replace(READ_COMMENT, "")}) == 1
    error = capsys.readouterr().err
    assert "definition of 'power_read' has no documentation comment" in error


def test_a_declaration_without_comment_is_rejected(repository, capsys):
    header = HEADER.replace(READ_COMMENT, "")
    assert repository({HEADER_PATH: header}) == 1
    error = capsys.readouterr().err
    assert f"{HEADER_PATH}:" in error
    assert "declaration of 'power_read' has no documentation comment" in error


def test_a_channel_with_a_different_comment_is_rejected(repository, capsys):
    channels = CHANNELS.replace("Published by the power service only.", "Published by power.")
    assert repository({CHANNELS_PATH: channels}) == 1
    assert "comment of 'power_state_channel' differs" in capsys.readouterr().err


def test_a_channel_without_comment_is_rejected(repository, capsys):
    assert repository({CHANNELS_PATH: SUPPRESSION + CHANNEL_DEFINITION}) == 1
    assert "definition of 'power_state_channel' has no documentation comment" in (
        capsys.readouterr().err
    )


def test_a_macro_without_semicolon_does_not_hide_the_next_comment(repository):
    macro = "DT_INST_FOREACH_STATUS_OKAY(POWER_DEFINE)\n\n"
    source = SOURCE.replace(READ_COMMENT, macro + READ_COMMENT)
    assert repository({SOURCE_PATH: source}) == 0


def test_only_the_pairs_of_the_given_files_are_checked(repository):
    channels = CHANNELS.replace("Published by the power service only.", "Published by power.")
    assert repository({CHANNELS_PATH: channels}, arguments=[SOURCE_PATH]) == 0
    assert repository({CHANNELS_PATH: channels}, arguments=[CHANNELS_PATH]) == 1
    assert repository({CHANNELS_PATH: channels}, arguments=[HEADER_PATH]) == 1


def test_fix_copies_the_declaration_comment_and_keeps_the_notes(repository):
    comment = (
        "/**\n * @brief Read the source.\n *\n * @param[out] source Source.\n *\n"
        " * @internal\n * Reads the GPIO of VBUS.\n * @endinternal\n */\n"
    )
    assert repository({SOURCE_PATH: SOURCE.replace(READ_COMMENT, comment)}, ["--fix"]) == 1
    fixed = (repository.root / SOURCE_PATH).read_text(encoding="utf-8")
    expected = READ_COMMENT.replace(
        " */\n", " *\n * @internal\n * Reads the GPIO of VBUS.\n * @endinternal\n */\n"
    )
    assert expected + READ_BODY in fixed
    assert repository({SOURCE_PATH: fixed}) == 0


def test_fix_adds_a_missing_comment_above_the_suppressions(repository):
    assert repository({CHANNELS_PATH: SUPPRESSION + CHANNEL_DEFINITION}, ["--fix"]) == 1
    fixed = (repository.root / CHANNELS_PATH).read_text(encoding="utf-8")
    assert fixed == CHANNELS
