# Releasing

`SCRIPT_VERSION` in `install.sh` is the only place this edition's version
lives. The installer writes it to `/etc/vps-autoscript/version.json` after
a successful verification, and `versions.json` on main lists the releases
the panels may update, repair or roll back to. Each entry names an exact
commit and the SHA-256 of that commit's `install.sh`, so a moved branch
can never change what a version means.

## Which number

Versions are `MAJOR.MINOR.PATCH`:

- **Patch** — a bug fix, with no new behaviour.
- **Minor** — a new feature or option, backwards compatible.
- **Major** — a breaking change: a state format older code cannot read,
  a removed option, a changed port or path.

README, comment and test-only changes get **no bump** and no release.
The three editions version independently; the same fix may be a different
number in each.

**Never reuse a version.** Once a number has been listed in
`versions.json` it means that exact commit forever, even if the release
turned out bad — publish a new patch instead, and leave the old entry in
place so a rollback can still be refused or chosen knowingly.

## Making a release

1. Bump `SCRIPT_VERSION` in `install.sh` and add the `CHANGELOG.md`
   entry. Refresh the component SHA-256 pins in `install.sh` if any
   component changed. If the state format changed, bump `STATE_VERSION`
   in `manage.py` in the same commit.
2. Test it: the local test suites, then a real install and rerun on a
   test VPS. A version nobody has installed is not a release.
3. Push the code to main. This commit is the release.
4. Then, in a **separate manifest commit**, add the entry to
   `versions.json`:

   ```json
   {"version": "1.0.0", "commit": "<40-hex commit from step 3>",
    "installer_sha256": "<sha256 of install.sh at that commit>",
    "released": "YYYY-MM-DD", "state_version": 2}
   ```

   `commit` is the full 40-character hash of the code commit — never a
   branch, a short hash, or the manifest commit itself.
   `installer_sha256` is hashed from `install.sh` **at that commit**
   (`git show <commit>:install.sh | sha256sum`), not from a working
   tree that may have moved on. `state_version` is `STATE_VERSION` in
   `manage.py` at that commit; the panels refuse a release whose state
   format is older than the server's, so a wrong number here either
   blocks a good rollback or allows a bad one.
5. Optionally tag the code commit (`v1.0.0`) and make a GitHub release.
   The panels never read tags; `versions.json` is the whole contract.

The order matters: the manifest comes last because it has to name a
commit that already exists on the remote, with the hash of the installer
exactly as pushed. Until step 4 lands, the panels honestly say there is
nothing new.

## Checking an entry

`manage.validate_versions_manifest` is strict — right edition, exactly
the known fields, strict versions with no duplicates, full hashes, a real
date — and the panels refuse the whole list rather than partly believing
it. Run the tests after editing `versions.json`, and check for updates
from a real install before announcing anything.
