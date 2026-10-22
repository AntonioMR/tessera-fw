# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""gitlint rules of the Tessera commit message format (docs/coding_standard.md, P7).

Loaded by gitlint through the extra-path option of .gitlint.
"""

from gitlint.options import IntOption
from gitlint.rules import CommitRule, RuleViolation

BULLET_PREFIX = "- "
CONTINUATION_PREFIX = "  "


class BodyStructure(CommitRule):
    """Body = optional introductory paragraph, then bullets, then optional free text.

    The introductory paragraph has at most `max-introduction-lines` lines. Each bullet starts with
    "- " and has at most `max-bullet-lines` lines, continuation lines indented by two spaces. Text
    after the bullets (issue references, build instructions, notes) has no length limit. Blank
    lines are allowed between the parts. URLs and trailers are removed before this rule runs
    (ignore-body-lines in .gitlint).
    """

    name = "body-structure"
    id = "UC1"
    options_spec = [
        IntOption("max-introduction-lines", 3, "Maximum lines of the introductory paragraph"),
        IntOption("max-bullet-lines", 2, "Maximum lines of each bullet"),
    ]

    def validate(self, commit):
        max_introduction_lines = self.options["max-introduction-lines"].value
        max_bullet_lines = self.options["max-bullet-lines"].value
        violations = []
        introduction_lines = 0
        bullet_lines = 0
        in_bullet = False
        bullets_seen = False

        # body[0] is the blank line after the title, which is line 2 of the message.
        for line_number, line in enumerate(commit.message.body, start=2):
            if not line.strip():
                continue
            if line.startswith(BULLET_PREFIX):
                in_bullet = True
                bullets_seen = True
                bullet_lines = 1
            elif in_bullet and line.startswith(CONTINUATION_PREFIX):
                bullet_lines += 1
                if bullet_lines == max_bullet_lines + 1:
                    violations.append(
                        RuleViolation(
                            self.id,
                            f"Bullet longer than {max_bullet_lines} lines",
                            line,
                            line_number,
                        )
                    )
            elif bullets_seen:
                # Free text after the bullets: no limit.
                in_bullet = False
            else:
                introduction_lines += 1
                if introduction_lines == max_introduction_lines + 1:
                    violations.append(
                        RuleViolation(
                            self.id,
                            f"Introductory paragraph longer than {max_introduction_lines} lines",
                            line,
                            line_number,
                        )
                    )
        return violations
