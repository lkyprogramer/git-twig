use super::*;
use std::os::unix::fs::PermissionsExt;

fn setup(java: bool) -> Result<Fixture> {
    let f = Fixture::new()?;
    if java {
        fs::write(f.source.join("Test.java"), "class Test {}")?;
        git(&f.source, &["add", "Test.java"])?;
        git(&f.source, &["commit", "-m", "java"])?;
    }
    let scripts = f.root.join("current/scripts");
    fs::create_dir_all(&scripts)?;
    fs::write(scripts.join("managed-java-worktree.mjs"), "")?;
    fs::write(scripts.join("notify-java-worktree.mjs"), "")?;
    fs::write(
        f.root.join("projects.json"),
        format!(
            r#"{{"aliases":[{{"id":"test","root":"{}"}}]}}"#,
            f.source.canonicalize()?.display()
        ),
    )?;
    let node = f.root.join("node");
    fs::write(
        &node,
        r#"#!/bin/sh
case "$1" in
*/managed-java-worktree.mjs)
  echo "$@" >> ../called
  if [ "$ACTION" = refused ]; then echo fallback; exit 0; fi
  if [ "$ACTION" = cancel ]; then kill -TERM "$PPID"; fi
  echo register
  read -r approval || exit 48
  [ "$approval" = proceed ] || exit 49
  echo approved > ../approved
  if [ "$ACTION" = interrupt ]; then
    kill -TERM "$PPID"
    exec git worktree add --detach ../feature HEAD
  fi
  exit 47 ;;
*/notify-java-worktree.mjs) echo "$2 $3" > ../notified ;;
esac
"#,
    )?;
    fs::set_permissions(node, fs::Permissions::from_mode(0o755))?;
    fs::create_dir(f.root.join("state"))?;
    let state = f.root.join("state/daemon.env");
    fs::write(&state, format!("NODE_BIN={}/node\n", f.root.display()))?;
    fs::set_permissions(state, fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

fn invoke(f: &Fixture) -> Command {
    let mut c = command(env!("CARGO_BIN_EXE_git-twig"), &f.source);
    c.env("CODEX_JAVA_LSP_RUNTIME_DIR", &f.root)
        .env("JAVA_LSP_PROJECTS_JSON", f.root.join("projects.json"))
        .env("JAVA_LSP_WORKTREE_PREWARM", "1")
        .env("JAVA_LSP_WORKTREE_INHERIT", "1")
        .env(
            "PATH",
            std::env::join_paths([f.root.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
                .unwrap(),
        )
        .arg("new");
    c
}

#[test]
fn never_register_twice_after_an_uncertain_checkout() -> Result<()> {
    let f = setup(true)?;
    let result = invoke(&f)
        .args(["-b", "topic", "../订单 one", "HEAD"])
        .output()?;
    assert_eq!(result.status.code(), Some(47));
    assert!(f.root.join("approved").exists());
    assert!(!f.root.join("订单 one").exists());
    assert_eq!(
        fs::read_to_string(f.root.join("called"))?.lines().count(),
        1
    );
    Ok(())
}

#[test]
fn explicit_refusal_preserves_twig_and_notifies_the_created_inode() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let f = setup(true)?;
    native(&checked(
        invoke(&f)
            .env("ACTION", "refused")
            .args(["--detach", "../feature"])
            .output()?,
    )?);
    clean(&f.destination())?;
    let path = f.destination().canonicalize()?;
    let m = path.metadata()?;
    let expected = format!("{} {}:{}\n", path.display(), m.dev(), m.ino());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while fs::read_to_string(f.root.join("notified")).ok().as_ref() != Some(&expected) {
        ensure!(
            std::time::Instant::now() < end,
            "missing notification for {expected}"
        );
        std::thread::yield_now();
    }
    Ok(())
}

#[test]
fn skip_non_java_disabled_and_registration_only() -> Result<()> {
    let f = setup(false)?;
    native(&checked(
        invoke(&f).args(["-b", "feature", "../feature"]).output()?,
    )?);
    assert!(!f.root.join("called").exists());
    let f = setup(true)?;
    native(&checked(
        invoke(&f)
            .env("JAVA_LSP_WORKTREE_PREWARM", "0")
            .args(["--detach", "../feature"])
            .output()?,
    )?);
    checked(
        invoke(&f)
            .args(["--no-checkout", "--detach", "../empty"])
            .output()?,
    )?;
    assert!(!f.root.join("called").exists());
    assert!(!f.root.join("empty/Test.java").exists());
    Ok(())
}

#[test]
fn installed_node_and_alias_win_over_project_path() -> Result<()> {
    let f = setup(true)?;
    std::os::unix::fs::symlink(&f.source, f.root.join("alias"))?;
    let registry = f.root.join("custom registry.json");
    fs::write(
        &registry,
        serde_json::json!({"aliases":[{"id":"java","root":f.root.join("alias")}]}).to_string(),
    )?;
    fs::write(
        f.root.join("state/daemon.env"),
        format!(
            "NODE_BIN={}/node\nJAVA_LSP_PROJECTS_JSON={}/custom\\ registry.json\n",
            f.root.display(),
            f.root.display()
        ),
    )?;
    let result = invoke(&f)
        .env_remove("JAVA_LSP_PROJECTS_JSON")
        .env("PATH", "/usr/bin:/bin")
        .args(["-b", "topic", "--", "../feature", "HEAD"])
        .output()?;
    assert_eq!(result.status.code(), Some(47));
    assert!(f.root.join("approved").exists());
    Ok(())
}

#[test]
fn delegated_checkout_notifies_only_after_success() -> Result<()> {
    let f = setup(true)?;
    checked(
        invoke(&f)
            .args(["--lock", "--reason", "review", "../feature"])
            .output()?,
    )?;
    assert!(!f.root.join("called").exists());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(4);
    while !f.root.join("notified").exists() {
        ensure!(
            std::time::Instant::now() < end,
            "no delegated checkout notification"
        );
        std::thread::yield_now();
    }
    clean(&f.destination())
}

#[test]
fn restrictive_umask_uses_normal_twig_permissions() -> Result<()> {
    let f = setup(true)?;
    let output = command("/bin/sh", &f.source)
        .env("CODEX_JAVA_LSP_RUNTIME_DIR", &f.root)
        .env("JAVA_LSP_PROJECTS_JSON", f.root.join("projects.json"))
        .args([
            "-c",
            r#"umask 077; exec "$1" new --detach ../feature"#,
            "test",
            env!("CARGO_BIN_EXE_git-twig"),
        ])
        .output()?;
    native(&checked(output)?);
    assert!(!f.root.join("called").exists());
    assert_eq!(
        f.destination()
            .join("Test.java")
            .metadata()?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    Ok(())
}

#[test]
fn deferred_interrupt_reports_completed_checkout() -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    let f = setup(true)?;
    let output = invoke(&f)
        .env("ACTION", "interrupt")
        .args(["--detach", "../feature"])
        .output()?;
    assert_eq!(output.status.signal(), Some(libc::SIGTERM));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("checkout completed before interruption")
    );
    clean(&f.destination())?;
    Ok(())
}

#[test]
fn interrupt_before_registration_does_not_create_or_retry() -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    let f = setup(true)?;
    let output = invoke(&f)
        .env("ACTION", "cancel")
        .args(["--detach", "../feature"])
        .output()?;
    assert_eq!(output.status.signal(), Some(libc::SIGTERM));
    assert!(!f.destination().exists());
    assert!(!f.root.join("approved").exists());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("checkout completed"));
    Ok(())
}

#[test]
fn registration_only_trailing_flag_skips_java() -> Result<()> {
    let f = setup(true)?;
    checked(
        invoke(&f)
            .args(["--detach", "../feature", "--no-checkout"])
            .output()?,
    )?;
    assert!(!f.root.join("called").exists());
    assert!(!f.destination().join("Test.java").exists());
    Ok(())
}
