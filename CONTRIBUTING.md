# Working on Heimdall protocol

## Setting up

Clone, then run the setup script once (on Windows, in Git Bash):

```
git clone <url>
scripts/setup-dev.sh
```

It turns on the git hooks in `.githooks` and switches to `dev`.

For the lint checks, install [gitleaks](https://github.com/gitleaks/gitleaks),
[shellcheck](https://www.shellcheck.net) and
[actionlint](https://github.com/rhysd/actionlint) if you can; the hooks and
`scripts/check.sh` use them when they are there.

## License

Contributions to the documentation in `docs/` are under the Creative
Commons Attribution 4.0 International license
([docs/LICENSE](docs/LICENSE)). Everything else is under the Apache
License, version 2.0 ([LICENSE](LICENSE)), as the protocol crates are.
See [License](README.md#license) in the README.

## Branches

- `dev` is where work happens. Branch from it, and open pull requests into
  it.
- `main` only ever holds releases: `dev` is merged into it by pull request
  when it is time for one.
- On GitHub, protect both: pull requests only, CI must pass, no force
  pushes.

## Commits

Commit messages are [Conventional Commits](https://www.conventionalcommits.org):
`TYPE(SCOPE): what changed`, such as `feat(rooms): let channel admins take
the floor` or `fix: keep the talk key working after reconnecting`. Types:
`feat` `fix` `perf` `refactor` `docs` `test` `build` `ci` `chore` `style`
`revert`. A `!` after the type marks a breaking change. The commit-msg
hook and CI check them.

## Checks

Nothing broken or private should get pushed, so the same checks run in
three places:

- **Before each commit** (`.githooks/pre-commit`): nothing that looks like
  local data or a secret is staged (`dev/`, databases, keys, `.env`
  files), gitleaks finds no secret in the staged changes (when gitleaks is
  installed), and the code is formatted (`cargo fmt --all` fixes it).
- **Before each push:** `scripts/check.sh`: formatting, clippy with
  warnings as errors, every test, and `scripts/lint-repo.sh`: gitleaks
  over the whole history, shellcheck on the scripts and hooks, and
  actionlint on the workflows. A lint tool that is not installed is
  skipped with a note; CI always runs it.
- **CI** (GitHub Actions, `.github/workflows/ci.yml`): the same check on
  Linux and Windows, a build with the oldest supported Rust, `cargo deny`
  (security advisories, licenses, where crates come from), the secrets,
  scripts and workflows check, and the commit messages of each pull
  request.

`git push --no-verify` skips the hook, for emergencies only: CI still runs.

## Versions

Versions follow [Semantic Versioning](https://semver.org). The repository
has one version, in `[workspace.package]` in `Cargo.toml`, which every crate
inherits; release tags are `vX.Y.Z`. Before 1.0, a breaking change or a new
feature raises the minor version and a fix the patch version.
`rust-version` there is the oldest Rust it builds with; CI checks it.

`crates/heimdall-build` names the builds of the server and the apps (their
build scripts call it): `X.Y.Z-dev.N` for a dev build, where N counts the
commits, or `X.Y.Z` with `HEIMDALL_RELEASE=1`, with the commit and the
protocol commit.

The wire protocol has its own number, `PROTOCOL_VERSION` in
`crates/heimdall-proto`. Raise it for any change an older server or client
would misread, and say so with a `!` in the commit.

This repository is a submodule of heimdall-server and heimdall-client.
Commit and push a change here first; then, in each of those, move the
submodule to it (`git -C protocol pull`, then commit `protocol` as
`build(protocol): ...`), and push. Dependabot also proposes these updates.

## Changelog and releases

`main` holds only released versions; everything else happens on `dev`. A
release is a tag, `vX.Y.Z`, on a commit of `main`: the protocol makes no
GitHub releases, since the server and the apps pin a commit of it as a
submodule rather than a published version.

CI builds the source release on every push: `scripts/source-archive.sh`
makes `dist/heimdall-protocol-VERSION-src.tar.gz` and its SHA-256, the
same bytes for the same commit.

### The changelog

`CHANGELOG.md` on `dev` keeps the next version's notes under
`## [X.Y.Z] Unreleased`, grouped as Added, Changed, Removed, Fixed and
Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/):
one line for each change that someone building a server or an app on the
protocol would notice, in the words the apps use, with defaults stated
("off by default"). The documentation in `docs/` holds the details. Add
the line in the same commit as the change; a change nobody would notice,
such as a refactor, needs none. Put what stops working with older apps,
servers or protocol users under Breaking changes, and what someone
has to do on moving to the version (a setting to change, an order to
update in, a step before or after) under Upgrading. Both come first in
the section, and only when the version has any.

### A release

1. On `dev` (by the usual pull request), run
   `python scripts/release.py X.Y.Z` (`--date YYYY-MM-DD` for another day
   than today). In one commit, it sets the version in `[workspace.package]`
   in `Cargo.toml`, which every crate inherits, and in `Cargo.lock`, and
   turns `## [X.Y.Z] Unreleased` into `## [X.Y.Z] <date>`; then it tags
   that commit `vX.Y.Z`. It refuses uncommitted changes, a version already
   tagged here or on `origin`, a version older than the current one, and
   an empty Unreleased section. It sets the version with `cargo
   set-version` when cargo-edit is installed, or else with tomlkit
   (`pip install tomlkit`).
2. Merge `dev` into `main` by pull request, and push the tag:
   `git push origin vX.Y.Z`.
3. Bring `dev` up to `main` (`git switch dev && git merge main`), then
   start the next version's notes: `python scripts/release.py --next`
   adds `## [X.Y.Z+1] Unreleased` in a commit of its own. Push `dev`.
4. Move the server's and the apps' `protocol` submodule to the release.

## Dependencies

Use well-known, maintained crates rather than writing our own, above all
for cryptography. `cargo deny check` vets new ones; Dependabot proposes
updates as pull requests into `dev` each week.

## Using AI tools

Heimdall itself is written with a lot of help from AI coding tools; see the
[README](README.md#how-heimdall-is-made). Contributions made with them are
welcome too, on the same terms as any other:

- Say in the pull request that you used one, and which.
- You are responsible for the change: read all of it, build it, test it, and
  be ready to explain it.
- Changes to encryption, login or what the server can see need a clear
  explanation of why they are safe, whoever or whatever wrote them.
- Coding agents: see [AGENTS.md](AGENTS.md) for the layout, commands and
  rules they most often need.

## Privacy and accessibility

These rules hold for every change:

- The server must not be able to hear or read what is said, or anyone's
  lists or keys: those stay end-to-end encrypted. It must not log
  conversations. Admins cannot snoop, by design.
- The apps must work fully with a screen reader: native controls with
  labels, and announcements spoken through it.
- The apps must also be clear to sighted people: a tidy layout, visible
  focus, and visible text for anything spoken or played as a sound.
