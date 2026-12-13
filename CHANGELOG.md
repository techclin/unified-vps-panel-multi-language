# Changelog

## 1.0.1

- Fix Python 3.12-only f-string syntax in the Telegram and web panels
  that made v1.0.0 fail during installation on Ubuntu 22.04
  (Python 3.10). No behaviour or translation changes.
- Add a regression test for the Python 3.10 syntax floor, including
  reused f-string quotes and backslashes that a grammar-version check
  on Python 3.12 does not catch.
- New © TECHCLIN headers: this edition is displayed as
  UNIFIED VPS GLOBAL, with block lettering in the terminal and the
  installed version shown prominently on terminal, Telegram and web.
  Internal edition and file names are unchanged.

## 1.0.0

First versioned release of the multi-language edition: the unified VPS
panel (terminal menu, Telegram and web panel) in 14 languages, with the
same 19 System & Tools options on every surface.

- The installer records its version after a successful verification, so
  the panels can say what is installed.
- System & Tools option 18 checks the released versions, updates to the
  latest, repairs the installed version, or rolls back to a previous
  one — in the terminal, on Telegram and on the web panel, in every
  language. `menu version`, `menu update` and `menu rollback` do the
  same from the command line.
- System & Tools is paged into four short groups (Status &
  performance, Domain & TLS, Maintenance & controls, Script & danger)
  on the terminal, Telegram and web, with Previous/Next/Back/Main menu
  and styled results instead of raw text dumps. Numbers, names and
  backends are unchanged.
- A release installer is fetched from its exact commit and checked
  against the SHA-256 in `versions.json` before anything runs, and a
  backup is taken first.

Rollback keeps accounts, settings and certificates, but it is not a
snapshot: packages are not downgraded, newer files or units may remain,
and an older script may refuse a newer Ubuntu.
