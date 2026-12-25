# Security policy

## Supported versions

Security fixes are made for the latest release only. If you can, confirm the
problem on the latest release before reporting it.

## Reporting a vulnerability

Please do not report security problems in public issues, pull requests, or
discussions.

Report privately through GitHub: open the repository's
[Security tab](https://github.com/wiresock/alighieri/security) and choose
**Report a vulnerability**. This creates a private security advisory that only
the maintainers and you can see.

If that button is not available to you, open an issue that asks for a private
contact channel and leave out all technical details.

## What to include

- The Alighieri version (`alighieri --version`), operating system, and how it
  was installed (release archive, `cargo install`, Homebrew, container image,
  or a source build).
- The affected part: the proxy server, an installer script, the container
  image, or the release process.
- The relevant configuration with secrets removed.
- Steps to reproduce, or a proof of concept, and what an attacker gains.

## What to expect

We aim to acknowledge a report within five working days. This is a goal, not a
guarantee.

After that we will tell you whether we can reproduce the problem and how we
plan to fix it. Please give us a reasonable time to release a fix before you
publish details. We are glad to credit you in the advisory unless you prefer
otherwise.
