# Changelog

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
