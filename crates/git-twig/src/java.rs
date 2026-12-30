//! Optional macOS handoff to an installed Java index owner. Twig never reads
//! owner credentials or installs hooks. Git retains ownership of registration.
use super::{git, signals};
use std::{
    env,
    ffi::OsString,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub(super) struct Checkout {
    node: PathBuf,
    scripts: PathBuf,
    target: PathBuf,
}

fn enabled(key: &str) -> bool {
    env::var_os(key).is_none_or(|v| v != "0")
}

fn absolute_env(key: &str, default: PathBuf) -> Option<PathBuf> {
    let path = env::var_os(key).map(PathBuf::from).unwrap_or(default);
    path.is_absolute().then_some(path)
}

// Read only absolute %q paths emitted by the installer. Never source shell state.
fn setting(state: &str, key: &str) -> Option<PathBuf> {
    let mut value = state
        .lines()
        .find_map(|line| line.strip_prefix(key))?
        .chars();
    let mut decoded = String::new();
    while let Some(c) = value.next() {
        decoded.push(if c == '\\' { value.next()? } else { c });
    }
    let path = PathBuf::from(decoded);
    path.is_absolute().then_some(path)
}

// Git owns parsing. For the notification we only need an unambiguous destination.
fn destination(args: &[OsString]) -> Option<&Path> {
    if args.first()? != "add" || args.iter().any(|arg| arg == "--no-checkout") {
        return None;
    }
    let mut words = args[1..].iter();
    loop {
        let word = words.next()?.to_str()?;
        match word {
            "-b" | "-B" | "--reason" => {
                words.next()?;
            }
            "--track" | "--no-track" | "-d" | "--detach" | "-f" | "--force" | "--lock" | "-q"
            | "--quiet" => {}
            "--" => return Some(Path::new(words.next()?.to_str()?)),
            flag if flag.starts_with("--reason=") => {}
            flag if flag.starts_with('-') => return None,
            path => return Some(Path::new(path)),
        }
    }
}

impl Checkout {
    pub(super) fn discover(cwd: &Path, args: &[OsString]) -> Option<Self> {
        let target = destination(args)?;
        if !enabled("JAVA_LSP_WORKTREE_PREWARM")
            || !cwd.join(".git").is_dir()
            || super::GIT_OVERRIDES
                .iter()
                .any(|key| env::var_os(key).is_some())
        {
            return None;
        }
        let home = PathBuf::from(env::var_os("HOME")?);
        let runtime = absolute_env(
            "CODEX_JAVA_LSP_RUNTIME_DIR",
            home.join("Library/Application Support/codex-java-lsp-ilv2"),
        )?;
        let file = runtime.join("state/daemon.env");
        let info = file.symlink_metadata().ok()?;
        // SAFETY: geteuid reads the effective user ID and takes no pointers.
        if !info.is_file() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
            return None;
        }
        let state = fs::read_to_string(file).ok()?;
        let node = setting(&state, "NODE_BIN=")?;
        let registry = absolute_env(
            "JAVA_LSP_PROJECTS_JSON",
            setting(&state, "JAVA_LSP_PROJECTS_JSON=")
                .unwrap_or_else(|| home.join(".config/codex-java-lsp/projects.json")),
        )?;
        let config: serde_json::Value = serde_json::from_slice(&fs::read(registry).ok()?).ok()?;
        if !config.get("aliases")?.as_array()?.iter().any(|item| {
            item.get("root")
                .and_then(|v| v.as_str())
                .map(Path::new)
                .is_some_and(|path| {
                    path == cwd
                        || (path.is_absolute() && path.canonicalize().is_ok_and(|root| root == cwd))
                })
        }) {
            return None;
        }
        let scripts = runtime.join("current/scripts").canonicalize().ok()?;
        if !git(cwd)
            .args(["ls-files", "--error-unmatch", "--", "*.java"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?
            .success()
        {
            return None;
        }
        Some(Self {
            node,
            scripts,
            target: cwd.join(target),
        })
    }

    // Only an explicit refusal before registration permits another creator.
    // Use Git directly for --no-checkout, avoiding recursion through PATH.
    pub(super) fn create(&self, cwd: &Path, args: &[OsString]) -> Option<i32> {
        let entry = self.scripts.join("managed-java-worktree.mjs");
        if !enabled("JAVA_LSP_WORKTREE_INHERIT")
            || !entry.is_file()
            || !matches!(args.get(1)?.to_str()?, "-b" | "-d" | "--detach")
            || args.iter().any(|v| v.to_str().is_none())
        {
            return None;
        }
        // The shared template is created by the owner. For non-default
        // permissions let Twig materialize under the caller's actual umask.
        let mask = Command::new("/bin/sh")
            .args(["-c", "umask"])
            .output()
            .ok()?;
        if !mask.status.success()
            || u32::from_str_radix(std::str::from_utf8(&mask.stdout).ok()?.trim(), 8).ok()? != 0o022
        {
            return None;
        }
        signals::defer();
        let result = self.run_creator(cwd, args, entry);
        if let Some(signal) = signals::resume() {
            if result == Some(0) {
                eprintln!(
                    "git-twig: checkout completed before interruption: {}",
                    self.target.display()
                );
            }
            signals::raise(signal);
        }
        result
    }

    fn run_creator(&self, cwd: &Path, args: &[OsString], entry: PathBuf) -> Option<i32> {
        let mut child = Command::new(&self.node)
            .process_group(0)
            .current_dir(cwd)
            .arg(entry)
            .arg("twig-v1")
            .args(&args[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        // The runtime requests permission exactly once, just before registration.
        // Older runtimes decline the versioned creator without touching Git.
        let mut line = String::new();
        if let Some(stdout) = child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            if reader.read_line(&mut line).is_ok()
                && line == "register\n"
                && signals::received().is_none()
                && let Some(pipe) = child.stdin.as_mut()
            {
                let _ = pipe.write_all(b"proceed\n");
            }
            drop(child.stdin.take());
            // Drain diagnostics before waiting even if the protocol is interrupted.
            let _ = std::io::copy(&mut reader, &mut std::io::sink());
        }
        match child.wait() {
            Ok(status) if status.success() && line == "fallback\n" => None,
            Ok(status) if status.success() && line != "register\n" => Some(1),
            Ok(status) => Some(status.code().unwrap_or(1)),
            Err(error) => {
                eprintln!("git-twig: checkout outcome unknown: {error}");
                Some(1)
            }
        }
    }

    pub(super) fn notify(&self, cwd: &Path) {
        let entry = self.scripts.join("notify-java-worktree.mjs");
        if !entry.is_file() {
            return;
        }
        let Ok(target) = self.target.canonicalize() else {
            return;
        };
        let Ok(info) = target.metadata() else {
            return;
        };
        // Bind the notice to this inode before returning to the caller.
        if let Ok(mut child) = Command::new(&self.node)
            .current_dir(cwd)
            .arg(entry)
            .arg(target)
            .arg(format!("{}:{}", info.dev(), info.ino()))
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let _ = std::thread::Builder::new().spawn(move || {
                let _ = child.wait();
            });
        }
    }
}
