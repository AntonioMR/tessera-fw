# Security policy

## Status

Tessera is in development. No release has been published, so no version is supported: fixes go to
`master`. The firmware runs on emulated hardware only and has not been audited. Do not use it to
protect real credentials.

## Reporting a vulnerability

Report it privately, through the **Security** tab of this repository → **Report a vulnerability**.
Do not open a public issue or pull request for it.

Include:

- the commit, and the module or file affected
- how to reproduce it: a test, a script or the host commands, and the target (`native_sim`,
  Renode or the badge)
- what an attacker gains, and what access the attack needs (USB, NFC, physical access to the board)

The project has a single maintainer, so answers can take a while. Once a fix exists, a disclosure
date is agreed with the reporter, and the report is credited unless the reporter prefers otherwise.

Findings about the hardware design ([tessera-hw](https://github.com/AntonioMR/tessera-hw)) can be
reported here too.

## Not vulnerabilities

- The keys of [keys/dev/](keys/dev/README.md) are public on purpose. They are development keys,
  never provisioned on a device that leaves development. The same applies to the development
  signing key of MCUboot in the SDK, which signs the application in every build.
- Weaknesses of the dependencies (Zephyr, the nRF Connect SDK, MCUboot, STSELib): report them to
  their projects. Report them here as well if the badge is exposed in a way that this firmware
  should prevent.
