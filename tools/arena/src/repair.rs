use std::path::{Path, PathBuf};
use std::process::Command;

struct Check {
    cargo_args: &'static [&'static str],
    must_print: &'static str,
}

enum Recipe {
    Patch {
        branch: &'static str,
        patch: &'static str,
        checks: &'static [Check],
    },
    NeedsDecision {
        reason: &'static str,
    },
}

const RECIPES: [(&str, Recipe); 2] = [
    (
        "alias/concurrent_commitment_register",
        Recipe::Patch {
            branch: "arena/repair-alias-commitment-toctou",
            patch: "alias-commitment-toctou.patch",
            checks: &[
                Check {
                    cargo_args: &["fmt", "--check"],
                    must_print: "",
                },
                Check {
                    cargo_args: &["clippy", "-j3", "--", "-D", "warnings"],
                    must_print: "",
                },
                Check {
                    cargo_args: &[
                        "test",
                        "-j3",
                        "--lib",
                        "register_rejects_same_commitment_from_a_second_did",
                    ],
                    must_print: "test result: ok. 1 passed",
                },
            ],
        },
    ),
    (
        "vault/stale_replay",
        Recipe::NeedsDecision {
            reason: "the fix adds a signed version to the vault write and breaks every existing client; the founders decide on design/vault-anti-rollback first",
        },
    ),
];

pub fn repair(finding: &str) -> Result<String, String> {
    let (_, recipe) = RECIPES
        .iter()
        .find(|(attack, _)| *attack == finding)
        .ok_or_else(|| format!("no recipe for {finding:?}; investigate it by hand"))?;
    match recipe {
        Recipe::NeedsDecision { reason } => Err(format!("refusing to repair {finding}: {reason}")),
        Recipe::Patch {
            branch,
            patch,
            checks,
        } => prepare_branch(branch, patch, checks),
    }
}

fn prepare_branch(branch: &str, patch: &str, checks: &[Check]) -> Result<String, String> {
    let repo = PathBuf::from(
        run(
            Path::new(env!("CARGO_MANIFEST_DIR")),
            "git",
            &["rev-parse", "--show-toplevel"],
        )?
        .trim(),
    );
    if let Ok(existing) = run(
        &repo,
        "git",
        &["rev-parse", "--short", &format!("refs/heads/{branch}")],
    ) {
        return Ok(format!(
            "{branch} is already prepared at {}",
            existing.trim()
        ));
    }
    let workspace = std::env::temp_dir().join(branch.replace('/', "-"));
    let workspace_arg = workspace.to_string_lossy().to_string();
    run(
        &repo,
        "git",
        &["worktree", "add", "-b", branch, &workspace_arg, "main"],
    )?;
    let patch_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("repairs")
        .join(patch);
    let prepared = run(&workspace, "git", &["am", &patch_path.to_string_lossy()])
        .and_then(|_| run_checks(&repo, &workspace, checks))
        .and_then(|_| run(&workspace, "git", &["log", "--oneline", "-1"]));
    let removed = run(
        &repo,
        "git",
        &["worktree", "remove", "--force", &workspace_arg],
    );
    match prepared {
        Ok(commit) => removed.map(|_| {
            format!(
                "prepared {branch}: {} — review, build and deploy are yours; nothing was pushed",
                commit.trim()
            )
        }),
        Err(error) => {
            run(&repo, "git", &["branch", "-D", branch])?;
            Err(format!(
                "could not prepare {branch}, branch removed: {error}"
            ))
        }
    }
}

fn run_checks(repo: &Path, workspace: &Path, checks: &[Check]) -> Result<(), String> {
    let shared_target = repo.join("target").to_string_lossy().to_string();
    checks.iter().try_for_each(|check| {
        let output = Command::new("cargo")
            .args(check.cargo_args)
            .current_dir(workspace)
            .env("CARGO_TARGET_DIR", &shared_target)
            .env("CARGO_INCREMENTAL", "0")
            .output()
            .map_err(|error| {
                format!(
                    "cargo {} could not start: {error}",
                    check.cargo_args.join(" ")
                )
            })?;
        let printed = String::from_utf8_lossy(&output.stdout);
        if output.status.success() && printed.contains(check.must_print) {
            return Ok(());
        }
        Err(format!(
            "cargo {} failed: {}{}",
            check.cargo_args.join(" "),
            printed,
            String::from_utf8_lossy(&output.stderr)
        ))
    })
}

fn run(dir: &Path, program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .map_err(|error| format!("{program} {} could not start: {error}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(test)]
mod tests {
    use super::repair;

    #[test]
    fn refuses_the_vault_rollback_and_unknown_findings_without_touching_git() {
        assert!(repair("vault/stale_replay")
            .unwrap_err()
            .contains("design/vault-anti-rollback"));
        assert!(repair("alias/unseen").unwrap_err().contains("no recipe"));
    }
}
