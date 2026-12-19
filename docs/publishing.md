# Publishing

Only the release owner can publish. Run the [release workflow](../.github/workflows/release.yml)
manually from `main`. Pushing a tag no longer starts a release.

`sevenz-turbo` is published after the `lzma-turbo` version its lockfile was
tested with, never before: the manifest names a caret floor on `lzma-turbo`
(the oldest version this crate needs, not a pin) and reaches it through
crates.io, `Cargo.lock` fixes the exact version CI built with `--locked`, and
the workflow rejects a `path` on that dependency.

## Setup and migration from tag publishing

1. In OpenTofu, set the release owner and verify that the repository Actions
   variable `RELEASE_OWNER_ID` contains that account's **numeric GitHub ID**.
   The owner can check their ID with `gh api user --jq .id`. An organization
   Actions variable shared with this repository also works. A login, secret
   or environment-scoped variable cannot satisfy the guard. It runs
   before any job enters an environment. If the ID is missing or mismatched,
   the workflow skips every job. Only the original owner can rerun it.
2. Use OpenTofu to restrict the `crates-io` environment to the `main` branch.
   Remove any old `v*` tag policy. The release owner must be the sole reviewer,
   with self-approval allowed and administrator bypass disabled.
3. Verify the [crates.io trusted publisher](https://crates.io/crates/sevenz-turbo/settings/new-trusted-publisher)
   for `scryer-media/sevenz-turbo`, workflow `release.yml`, environment
   `crates-io`. The publish job uses OIDC for a short-lived token.
   Only the GitHub release job requests `contents: write`.

## Each release

1. Make sure the `lzma-turbo` version named in `Cargo.toml` is on crates.io,
   and that the dependency line carries no `path`. While the two crates are
   developed side by side the line may carry `version` and `path` together.
   `cargo` uses the sibling checkout and `cargo publish` would use the
   version, but CI has no sibling checkout, so the path is dropped before
   the release commit.
2. Prepare a pull request for `main` with these changes.
   - Set `version` in `Cargo.toml` and refresh `Cargo.lock`.
   - Make sure `CHANGELOG.md` has a `## <version>` heading that is not marked
     unreleased (the closed `## Fork` section stays where it is; it is not a
     release note).
   - Sign the commits and merge through a pull request. Wait for the `ci`
     push run on the exact `main` commit to pass, including `ci-complete`.
3. Actions → `release` → Run workflow, branch `main`, `dry_run` left on. The
   run checks the package without publishing. It skips branches other than
   `main`. It rejects a version below the newest on crates.io, a changelog section
   missing or still marked unreleased, a `path` on `lzma-turbo`, a tag
   `v<version>` at another commit, a commit whose `ci-complete` is not green,
   a public API change larger than the version bump (`cargo semver-checks`),
   and a crate that does not package.
4. Run it again on the same commit with `dry_run` off. Review the commit
   and approve the `crates-io` deployment. The workflow publishes to crates.io,
   then creates the tag `v<version>` at the verified commit and the release with
   the changelog section as its notes. A run that fails after the upload can
   be rerun. A version already on crates.io, a tag already at that commit and
   a release that already exists are all taken as done.

## Local checks

`cargo xtask release --dry-run` checks the checkout, runs tests and checks
packaging. Add `--skip-tests` to omit native tests and doctests locally.
These checks cannot publish or create a tag. Both `cargo xtask release` without
`--dry-run` and the retired `--publish` option exit with an error before
running checks. Use the manual workflow above to publish.
