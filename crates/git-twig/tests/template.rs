#![cfg(target_os = "macos")]
use anyhow::{Result, ensure};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};
fn git(root: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgSign=false",
        ])
        .args(args)
        .output()?;
    ensure!(output.status.success(), "{:?}", output.stderr);
    Ok(String::from_utf8(output.stdout)?.trim().into())
}
#[test]
fn tree_provider_is_independent_of_donor_and_detects_edits() -> Result<()> {
    let base = fs::canonicalize("../../target")?.join(format!(
        "tree-provider-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    fs::create_dir(&base)?;
    for name in [
        "repo", "cache", "one", "two", "three", "escape", "indirect", "large",
    ] {
        let dir = base.join(name);
        fs::create_dir(&dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let repo = base.join("repo");
    git(&repo, &["init", "-q"])?;
    fs::write(repo.join("文档"), "committed")?;
    fs::write(repo.join("file"), "original")?;
    git(&repo, &["add", "."])?;
    git(&repo, &["commit", "-qm", "initial"])?;
    let tree = git(&repo, &["rev-parse", "HEAD^{tree}"])?;
    fs::write(repo.join("文档"), "staged")?;
    git(&repo, &["add", "."])?;
    fs::remove_file(repo.join("文档"))?;
    let pin = std::cell::RefCell::new(String::from("new"));
    let run = |id: &str, stage: &str| -> Result<serde_json::Value> {
        let output = Command::new(env!("CARGO_BIN_EXE_git-twig"))
            .current_dir(&repo)
            .args(["template-v1", id])
            .arg(base.join("cache"))
            .arg(base.join(stage))
            .arg(&repo)
            .arg(pin.borrow().as_str())
            .output()?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let proof: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        *pin.borrow_mut() = proof["pin"].as_str().unwrap().to_owned();
        Ok(proof)
    };
    assert_eq!(run(&tree, "one")?["checked"], 2);
    fs::write(repo.join("file"), "unrelated")?;
    let second = run(&tree, "two")?;
    assert_eq!(second["checked"], 0);
    let target = base.join("two/checkout");
    assert_eq!(fs::read_to_string(target.join("文档"))?, "committed");
    let verify = || {
        Command::new(env!("CARGO_BIN_EXE_git-twig"))
            .arg("verify-template-v1")
            .arg(&target)
            .arg(second["seal"].as_str().unwrap())
            .output()
    };
    assert!(verify()?.status.success());
    fs::write(target.join("file"), "modified")?;
    assert!(!verify()?.status.success());
    git(&repo, &["commit", "-qm", "change one"])?;
    assert_eq!(
        run(&git(&repo, &["rev-parse", "HEAD^{tree}"])?, "three")?["checked"],
        1
    );
    assert_eq!(
        fs::read_to_string(base.join("three/checkout/文档"))?,
        "staged"
    );
    std::os::unix::fs::symlink("../data/file", repo.join("escape"))?;
    git(&repo, &["add", "escape"])?;
    assert!(run(&git(&repo, &["write-tree"])?, "escape").is_err());
    git(&repo, &["rm", "--cached", "-q", "escape"])?;
    fs::remove_file(repo.join("escape"))?;
    std::os::unix::fs::symlink(".", repo.join("alias"))?;
    std::os::unix::fs::symlink("alias/../data/file", repo.join("escape"))?;
    git(&repo, &["add", "alias", "escape"])?;
    assert!(run(&git(&repo, &["write-tree"])?, "indirect").is_err());
    git(&repo, &["rm", "--cached", "-q", "escape", "alias"])?;
    fs::File::create(repo.join("large"))?.set_len((64 << 20) + 1)?;
    git(&repo, &["add", "large"])?;
    assert!(run(&git(&repo, &["write-tree"])?, "large").is_err());
    assert!(!base.join("large/next").exists());
    git(&repo, &["rm", "--cached", "-q", "large"])?;
    for i in 0..513 {
        fs::write(repo.join(format!("测试-{i}")), i.to_string())?;
    }
    git(&repo, &["add", "--", "测试-*"])?;
    let bulk = git(&repo, &["write-tree"])?;
    let cache = base.join("cache");
    fs::rename(&cache, base.join("prior"))?;
    fs::create_dir(&cache)?;
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o700))?;
    *pin.borrow_mut() = "new".into();
    assert_eq!(run(&bulk, "large")?["checked"], 515);
    for i in 0..513 {
        assert_eq!(
            fs::read_to_string(base.join(format!("large/checkout/测试-{i}")))?,
            i.to_string()
        );
    }
    let data = cache.join("current/data");
    let probe = base.join("injected");
    fs::create_dir(&probe)?;
    fs::set_permissions(&probe, fs::Permissions::from_mode(0o700))?;
    fs::write(data.join(".git"), "unexpected")?;
    assert!(run(&bulk, "injected").is_err());
    assert!(!probe.join("checkout").exists());
    fs::remove_file(data.join(".git"))?;
    let mode = fs::metadata(&data)?.permissions().mode();
    fs::set_permissions(&data, fs::Permissions::from_mode(mode ^ 0o020))?;
    assert!(run(&bulk, "injected").is_err());
    assert!(!probe.join("checkout").exists());
    Ok(())
}
