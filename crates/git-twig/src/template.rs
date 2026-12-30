//! Private APFS checkout provider. The caller allocates a private session and
//! an empty stage per request. No path in the working checkout supplies bytes.
use crate::{
    checkout::Checkout,
    git,
    index::Stat,
    native,
    tree::{self, Entry, Kind},
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::Read,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
    process::Stdio,
};

type Hashes = BTreeMap<String, (String, String)>;

fn private(path: &Path) -> Result<()> {
    // SAFETY: geteuid takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let s = fs::symlink_metadata(path)?;
    ensure!(
        path.is_absolute()
            && path.canonicalize()? == path
            && s.is_dir()
            && s.mode() & 0o077 == 0
            && s.uid() == uid,
        "private directory required"
    );
    Ok(())
}

// Descendant ctimes include membership changes and writes with restored mtime.
// The root moves during Git registration, so bind its identity and enumerate its children.
fn census(root: &Path, registered: bool) -> Result<String> {
    fn walk(path: &Path, hash: &mut Sha256, top: bool, registered: bool) -> Result<()> {
        let st = fs::symlink_metadata(path)?;
        ensure!(!top || st.is_dir(), "unexpected root");
        hash.update(st.dev().to_be_bytes());
        hash.update(st.ino().to_be_bytes());
        hash.update(st.mode().to_be_bytes());
        if !top {
            hash.update(st.ctime().to_be_bytes());
            hash.update(st.ctime_nsec().to_be_bytes());
            hash.update(st.len().to_be_bytes());
        }
        if st.is_dir() {
            let mut children = fs::read_dir(path)?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<std::io::Result<Vec<_>>>()?;
            children.sort();
            for name in children {
                if top && name.eq_ignore_ascii_case(".git") {
                    ensure!(registered && name == ".git", "unexpected Git marker");
                    continue;
                }
                hash.update([1]);
                hash.update(name.as_bytes());
                hash.update([0]);
                walk(&path.join(name), hash, false, false)?;
            }
            hash.update([0]);
        }
        Ok(())
    }
    let mut h = Sha256::new();
    walk(root, &mut h, true, registered)?;
    Ok(hex(&h.finalize()))
}

fn certify(root: &Path, entry: &Entry) -> Result<String> {
    let p = root.join(&entry.path);
    let st = fs::symlink_metadata(&p)?;
    let bytes = if entry.kind == Kind::Symlink {
        let target = fs::read_link(&p)?;
        // A link which escapes and then re-enters through the temporary
        // directory name would resolve differently after the Git move.
        let mut directory = p.parent().context("missing parent")?.to_owned();
        let mut parts = target.components().peekable();
        while let Some(component) = parts.next() {
            use std::path::Component;
            match component {
                Component::ParentDir => {
                    ensure!(directory != root && directory.pop(), "external link");
                }
                Component::Normal(name) if !name.eq_ignore_ascii_case(".git") => {
                    directory.push(name);
                    if parts.peek().is_some() {
                        ensure!(fs::symlink_metadata(&directory)?.is_dir(), "indirect link");
                    }
                }
                Component::CurDir => (),
                _ => anyhow::bail!("external link"),
            }
        }
        ensure!(p.canonicalize()?.starts_with(root), "external link");
        target.as_os_str().as_bytes().to_vec()
    } else {
        ensure!(st.is_file() && st.len() <= 64 << 20, "unsupported file");
        let data = fs::read(p)?;
        ensure!(
            data.iter().take(8000).any(|b| *b == 0) || !data.windows(2).any(|p| p == b"\r\n"),
            "unsupported EOL"
        );
        data
    };
    let mut h = Sha1::new();
    h.update(format!("blob {}\0", bytes.len()));
    h.update(&bytes);
    ensure!(hex(&h.finalize()) == entry.object.as_str(), "blob mismatch");
    Ok(hex(&Sha256::digest(&bytes)))
}

fn name(entry: &Entry) -> Result<&str> {
    let name = entry.path.to_str().context("UTF-8 path required")?;
    ensure!(
        name.len() < 4095
            && !name.contains('\\')
            && !name.bytes().any(|b| b < 32)
            && !name.split('/').any(|v| matches!(v, "" | "." | "..")
                || v.eq_ignore_ascii_case(".gitattributes")
                || v.eq_ignore_ascii_case(".gitmodules"))
            && entry.kind != Kind::Submodule,
        "unsupported entry"
    );
    Ok(name)
}

fn certify_files(root: &Path, files: &[&Entry]) -> Result<Vec<String>> {
    let check = |chunk: &[&Entry]| {
        chunk
            .iter()
            .map(|entry| certify(root, entry))
            .collect::<Result<Vec<_>>>()
    };
    // Keep the serial memory bound even for trees with large binary blobs.
    if files.len() < 512
        || files
            .iter()
            .any(|e| e.blob_bytes.is_none_or(|n| n > 16 << 20))
    {
        return check(files);
    }
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for chunk in files.chunks(files.len().div_ceil(4)) {
            workers.push(std::thread::Builder::new().spawn_scoped(scope, move || check(chunk))?);
        }
        let mut hashes = Vec::with_capacity(files.len());
        for worker in workers {
            hashes.extend(
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("certification failed"))??,
            );
        }
        Ok(hashes)
    })
}

fn build(
    source: &Path,
    dir: &Path,
    id: &str,
    entries: &[Entry],
    old: Option<(&Path, &Hashes)>,
) -> Result<(Hashes, usize, String)> {
    fs::create_dir(dir)?;
    let data = dir.join("data");
    fs::create_dir(&data)?;
    let index = dir.join("index");
    let checkout = Checkout::for_template(source, &data, &index)?;
    checkout.initialize(id)?;
    ensure!(
        checkout.policy(entries)?.raw_template(),
        "non-raw checkout policy"
    );
    let mut hashes = Hashes::new();
    let mut fresh = vec![];
    let mut created = std::collections::BTreeSet::new();
    for entry in entries {
        let path = name(entry)?;
        let key = format!("{:?}:{}", entry.kind, entry.object.as_str());
        if let Some((previous, map)) = old
            && entry.kind != Kind::Symlink
            && let Some((prior, hash)) = map.get(path)
            && prior == &key
        {
            let to = data.join(path);
            let mut parent = data.clone();
            for part in entry.path.parent().context("missing parent")? {
                parent.push(part);
                if created.insert(parent.clone()) {
                    fs::create_dir(&parent)?;
                }
            }
            native::clone_path(&previous.join(path), &to)?;
            hashes.insert(path.into(), (key, hash.clone()));
        } else {
            fresh.push(entry);
        }
    }
    if fresh.len() == entries.len() && fresh.len() >= 512 {
        checkout.write_full_template()?;
    } else {
        checkout.write_paths(&fresh.iter().map(|e| e.path.as_path()).collect::<Vec<_>>())?;
    }
    let seal = census(&data, false)?;
    for (entry, hash) in fresh.iter().zip(certify_files(&data, &fresh)?) {
        hashes.insert(
            name(entry)?.into(),
            (format!("{:?}:{}", entry.kind, entry.object.as_str()), hash),
        );
    }
    ensure!(
        seal == census(&data, false)?,
        "template changed during certification"
    );
    Ok((hashes, fresh.len(), seal))
}

fn entries(source: &Path, id: &str) -> Result<Vec<Entry>> {
    ensure!(
        id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid tree"
    );
    const LIMIT: u64 = 16 << 20;
    let mut child = git(source)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["ls-tree", "-rlz", "--full-tree", id])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut list = Vec::new();
    let read = child
        .stdout
        .take()
        .context("missing listing")?
        .take(LIMIT + 1)
        .read_to_end(&mut list);
    // Drop the pipe before waiting, including on overflow or read failure.
    if read.is_err() || list.len() as u64 > LIMIT {
        let _ = child.kill();
    }
    let status = child.wait()?;
    read?;
    ensure!(
        status.success()
            && list.len() as u64 <= LIMIT
            && list.iter().filter(|b| **b == 0).count() <= 100_000,
        "unsupported tree size"
    );
    let entries = tree::parse(&list)?;
    ensure!(!entries.is_empty(), "empty tree");
    for e in &entries {
        name(e)?;
        ensure!(
            e.blob_bytes.is_some_and(|n| n <= 64 << 20),
            "unsupported blob size"
        );
    }
    Ok(entries)
}

fn stage(source: &Path, id: &str, cache: &Path, out: &Path, pin: &str) -> Result<()> {
    private(cache)?;
    private(out)?;
    ensure!(fs::read_dir(out)?.next().is_none(), "stage must be empty");
    let entries = entries(source, id)?;
    let lock = fs::File::open(cache)?;
    lock.lock()?;
    let current = cache.join("current");
    let data = current.join("data");
    let manifest = current.join("manifest");
    let previous: Option<(String, Hashes, String)> = if current.try_exists()? {
        let bytes = fs::read(&manifest)?;
        ensure!(hex(&Sha256::digest(&bytes)) == pin, "manifest changed");
        let record: (String, Hashes, String) = serde_json::from_slice(&bytes)?;
        ensure!(record.2 == census(&data, false)?, "template changed");
        Some(record)
    } else {
        None
    };
    let (hashes, checked, seal) = if let Some((tree, hashes, seal)) = &previous
        && tree == id
    {
        (hashes.clone(), 0, seal.clone())
    } else {
        let next = out.join("next");
        let built = build(
            source,
            &next,
            id,
            &entries,
            previous.as_ref().map(|r| (data.as_path(), &r.1)),
        )?;
        if let Some((_, _, old)) = previous {
            ensure!(old == census(&data, false)?, "previous template changed");
            crate::rename::exclusive(&current, &out.join("retired"))?;
        }
        fs::write(
            next.join("manifest"),
            serde_json::to_vec(&(id, &built.0, &built.2))?,
        )?;
        crate::rename::exclusive(&next, &current)?;
        built
    };
    let dest = out.join("checkout");
    native::clone_path(&data, &dest)?;
    ensure!(
        seal == census(&data, false)?,
        "template changed during clone"
    );
    let pin = hex(&Sha256::digest(serde_json::to_vec(&(id, &hashes, &seal))?));
    drop(lock);
    let stamp = census(&dest, false)?;
    let index = out.join("index");
    let checkout = Checkout::for_template(source, &dest, &index)?;
    checkout.initialize(id)?;
    ensure!(
        checkout.policy(&entries)?.raw_template(),
        "unsupported checkout"
    );
    let stats = entries
        .iter()
        .map(|e| -> Result<_> {
            let s = fs::symlink_metadata(dest.join(&e.path))?;
            Ok(s.is_file().then(|| Stat::of(&s)))
        })
        .collect::<Result<Vec<_>>>()?;
    checkout.record(id, &entries, &stats)?;
    ensure!(stamp == census(&dest, false)?, "stage changed");
    let bytes = serde_json::to_vec(&hashes)?;
    fs::write(out.join("hashes.json"), &bytes)?;
    println!(
        "{}",
        json!({"version":1,"pin":pin,"tree":id,"seal":stamp,"checked":checked,"digest":hex(&Sha256::digest(&bytes))})
    );
    Ok(())
}

// A managed provider has its own process group so a deadline can cancel Git
// without signalling the owner. Only the owner holds the write end of stdin.
// EOF (including abrupt owner death) tears down the entire group, even when
// checkout-index is blocked. Never signal the invoking shell's group.
fn watch_owner(expected: u32) -> Result<()> {
    // SAFETY: getpgrp and getppid have no preconditions.
    let (group, parent) = unsafe { (libc::getpgrp(), libc::getppid()) };
    ensure!(
        u32::try_from(group)? == std::process::id() && u32::try_from(parent)? == expected,
        "invalid owner group"
    );
    std::thread::Builder::new()
        .name("owner-pipe".into())
        .spawn(move || {
            let mut byte = [0u8; 1];
            let _ = std::io::stdin().read(&mut byte);
            // SAFETY: this group was created exclusively for this invocation.
            unsafe {
                libc::killpg(group, libc::SIGKILL);
            }
        })?;
    Ok(())
}

pub(crate) fn run(cmd: &str, args: &[OsString]) -> Result<i32> {
    if cmd == "verify-template-v1" {
        ensure!(
            args.len() == 2 && census(Path::new(&args[0]), true)? == args[1].to_str().unwrap_or(""),
            "checkout changed"
        );
    } else {
        ensure!(
            matches!(args.len(), 5 | 6),
            "expected tree, session directory, stage, repository and pin"
        );
        if let Some(pid) = args.get(5) {
            watch_owner(pid.to_str().context("invalid owner")?.parse()?)?;
        }
        stage(
            Path::new(&args[3]),
            args[0].to_str().context("invalid tree")?,
            Path::new(&args[1]),
            Path::new(&args[2]),
            args[4].to_str().context("invalid pin")?,
        )?;
    }
    Ok(0)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").expect("formatting a String cannot fail");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_path_policy() {
        let valid = |path: &str| {
            let listing = format!("100644 blob {} 1\t{path}\0", "f".repeat(40));
            tree::parse(listing.as_bytes())
                .is_ok_and(|items| items.len() == 1 && name(&items[0]).is_ok())
        };
        assert!(valid("中文/文件.txt"));
        assert!(valid(&"x".repeat(4094)));
        for bad in [
            "",
            ".Git/HEAD",
            "/tmp/a",
            "../x",
            "a//b",
            "a/./b",
            "src/.gitattributes",
            ".gitmodules",
            "a\n",
            "a\u{1}",
            "a\\b",
            &"x".repeat(4095),
        ] {
            assert!(!valid(bad), "{bad:?}");
        }
        let sub = format!("160000 commit {} -\tsub\0", "f".repeat(40));
        assert!(name(&tree::parse(sub.as_bytes()).unwrap()[0]).is_err());
    }
}
