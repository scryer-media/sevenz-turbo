//! Local release checks only. The release owner publishes through the manual
//! GitHub Actions workflow on main. See `docs/publishing.md`.

use std::{env, process::ExitCode};

use crate::cmd::{capture, cargo, read, repo_root, succeeds};

/// The crate this repository publishes.
const CRATE: &str = "sevenz-turbo";
const CHANGELOG: &str = "CHANGELOG.md";
const README: &str = "README.md";
/// Dependencies developed in a sibling checkout. A released manifest must
/// reach them through crates.io alone, because CI has no sibling checkout.
const SIBLING_DEPS: &[&str] = &["lzma-turbo"];

const USAGE: &str = "\
cargo xtask release --dry-run [--skip-tests]

  --dry-run     check the local checkout and package without publishing
  --skip-tests  omit native tests and doctests from these local checks

To publish, the release owner must run the release workflow on main in GitHub Actions.
Pushing a tag no longer starts a release. See docs/publishing.md.";

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Help,
    Check { skip_tests: bool },
}

fn parse(args: impl Iterator<Item = String>) -> Result<Mode, String> {
    let (mut dry_run, mut skip_tests) = (false, false);
    for arg in args {
        match arg.as_str() {
            "--dry-run" => dry_run = true,
            "--skip-tests" => skip_tests = true,
            "-h" | "--help" => return Ok(Mode::Help),
            "--publish" => return Err("local publishing with --publish has been retired".into()),
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    if !dry_run {
        return Err("local tagging and publishing have been retired".into());
    }
    Ok(Mode::Check { skip_tests })
}

pub fn release(args: impl Iterator<Item = String>) -> ExitCode {
    match parse(args) {
        Ok(Mode::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Mode::Check { skip_tests }) => Checks { problems: 0 }.run(skip_tests),
        Err(message) => {
            eprintln!("release: {message}\\n\\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

struct Checks {
    problems: u32,
}

impl Checks {
    fn problem(&mut self, message: &str) {
        eprintln!("release: {message}");
        self.problems += 1;
    }

    fn run(&mut self, skip_tests: bool) -> ExitCode {
        let root = repo_root();
        env::set_current_dir(&root).expect("enter the repository root");

        let Some(version) = crate_version() else {
            eprintln!("release: `cargo pkgid -p {CRATE}` did not name a version");
            return ExitCode::FAILURE;
        };
        let minor = version
            .rsplit_once('.')
            .map_or(version.as_str(), |(minor, _)| minor);
        let tag = format!("v{version}");
        println!("release: {CRATE} {version}");

        let branch = capture("git", &["branch", "--show-current"]).unwrap_or_default();
        if branch != "main" {
            self.problem(&format!("on '{branch}', releases are cut from main"));
        }
        let dirty = capture("git", &["status", "--porcelain"]).unwrap_or_default();
        if !dirty.is_empty() {
            self.problem(&format!("the tree is not clean:\n{dirty}"));
        }
        if !succeeds("git", &["verify-commit", "HEAD"]) {
            self.problem("HEAD is not a signed commit");
        }
        let tagged = succeeds(
            "git",
            &["rev-parse", "-q", "--verify", &format!("refs/tags/{tag}")],
        );
        if tagged {
            let at = capture("git", &["rev-parse", &format!("{tag}^{{commit}}")]);
            let head = capture("git", &["rev-parse", "HEAD"]);
            if at.is_none() || at != head {
                self.problem(&format!("tag {tag} exists and is not at HEAD"));
            } else if !succeeds("git", &["verify-tag", &tag]) {
                self.problem(&format!("tag {tag} exists and is not a signed tag"));
            } else {
                println!("release: verified the existing signed tag {tag} at HEAD");
            }
        }

        let changelog = read(&root, CHANGELOG);
        match changelog
            .lines()
            .find(|line| is_version_heading(line, &version))
        {
            None => self.problem(&format!("{CHANGELOG} has no '## {version}' section")),
            Some(heading) if heading.to_lowercase().contains("unreleased") => self.problem(
                &format!("{CHANGELOG} still calls {version} unreleased: '{heading}'"),
            ),
            Some(_) => {}
        }

        // The README's dependency lines may name the full version or just
        // major.minor.
        let readme = read(&root, README);
        let shown = [&version[..], minor].iter().any(|v| {
            readme.lines().any(|line| {
                line.starts_with(&format!("{CRATE} = \"{v}\""))
                    || line.starts_with(&format!("{CRATE} = {{ version = \"{v}\""))
            })
        });
        if !shown {
            self.problem(&format!(
                "{README} shows neither \"{version}\" nor \"{minor}\" in its dependency lines"
            ));
        }

        let manifest = read(&root, "Cargo.toml");
        for dep in SIBLING_DEPS {
            let by_path = manifest.lines().any(|line| {
                line.strip_prefix(dep)
                    .is_some_and(|rest| rest.trim_start().starts_with('=') && rest.contains("path"))
            });
            if by_path {
                self.problem(&format!(
                    "Cargo.toml still reaches {dep} by path; drop the path once that version is on crates.io"
                ));
            }
        }

        if skip_tests {
            println!("release: skipping native tests and doctests");
        } else {
            println!(
                "release: cargo nextest run --locked --workspace --exclude wasm-conformance --release"
            );
            if env::var_os("BZIP2_TURBO_7ZZ").is_none() {
                self.problem(
                    "native tests require BZIP2_TURBO_7ZZ pointing to the pinned reference; build it with bash .github/scripts/build-bzip2-oracle.sh and use the printed executable path",
                );
            } else if !cargo(&[
                "nextest",
                "run",
                "--locked",
                "--workspace",
                // The wasm conformance harness builds wasmtime and needs a
                // wasip1 std; it has its own CI job and is not a release gate.
                "--exclude",
                "wasm-conformance",
                "--release",
                "--no-fail-fast",
            ]) {
                self.problem("tests failed");
            }
            // Nextest runs native tests; rustdoc still runs documentation examples.
            println!(
                "release: cargo test --doc --locked --workspace --exclude wasm-conformance --release"
            );
            if !cargo(&[
                "test",
                "--doc",
                "--locked",
                "--workspace",
                "--exclude",
                "wasm-conformance",
                "--release",
                "--no-fail-fast",
            ]) {
                self.problem("doctests failed");
            }
        }

        println!("release: cargo publish --dry-run");
        let mut package = vec!["publish", "-p", CRATE, "--locked", "--dry-run"];
        if !dirty.is_empty() {
            package.push("--allow-dirty");
        }
        if !cargo(&package) {
            self.problem("cargo publish --dry-run failed");
        }

        if self.problems == 0 {
            println!("release: local checks passed. No tag was created or published.");
            ExitCode::SUCCESS
        } else {
            eprintln!("release: dry run found {} problem(s)", self.problems);
            ExitCode::FAILURE
        }
    }
}

/// `## 0.3.0`, `## 0.3.0 - 2026-09-17` or `## [0.3.0]`, but not `## 0.3.01`.
fn is_version_heading(line: &str, version: &str) -> bool {
    let Some(rest) = line.strip_prefix("## ") else {
        return false;
    };
    let rest = rest.strip_prefix('[').unwrap_or(rest);
    rest.strip_prefix(version).is_some_and(|tail| {
        !tail
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '.')
    })
}

fn crate_version() -> Option<String> {
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let id = capture(&cargo, &["pkgid", "-p", CRATE])?;
    let version = id.rsplit(['#', '@']).next()?;
    Some(version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{Mode, is_version_heading, parse};

    #[test]
    fn local_publishing_is_rejected_before_any_checks() {
        for args in [
            &[][..],
            &["--publish"],
            &["--skip-tests"],
            &["--dry-run", "--publish"],
            &["--publish", "--skip-tests"],
        ] {
            assert!(parse(args.iter().map(|arg| (*arg).to_owned())).is_err());
        }
    }

    #[test]
    fn only_explicit_dry_runs_select_local_checks() {
        for skip_tests in [false, true] {
            let mut args = vec!["--dry-run".to_owned()];
            if skip_tests {
                args.push("--skip-tests".to_owned());
            }
            assert_eq!(parse(args.into_iter()), Ok(Mode::Check { skip_tests }));
        }
        assert_eq!(parse(["--help".to_owned()].into_iter()), Ok(Mode::Help));
    }

    #[test]
    fn a_heading_names_exactly_its_version() {
        assert!(is_version_heading("## 0.3.0", "0.3.0"));
        assert!(is_version_heading("## 0.3.0 - 2026-09-17", "0.3.0"));
        assert!(is_version_heading("## [0.3.0] - 2026-09-17", "0.3.0"));
        assert!(is_version_heading("## 0.3.0 (unreleased)", "0.3.0"));
        assert!(!is_version_heading("## 0.3.01", "0.3.0"));
        assert!(!is_version_heading("## 0.3.0.1", "0.3.0"));
        assert!(!is_version_heading("### 0.3.0", "0.3.0"));
        assert!(!is_version_heading("## Fork", "0.3.0"));
    }
}
