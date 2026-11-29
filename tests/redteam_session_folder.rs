//! redteam_session_folder.rs — the red-team rows for a session's own folder (H16a): `mount`'s `create`, the `uploads`
//! shape, and the `.git/info/exclude` line. What a workspace the host did not write, or a page steering the worker that
//! calls it, must NOT make the host do.
//!
//! The properties, one section each:
//!   A. the exclude line lands where GIT READS it: a linked worktree's COMMON dir (`<gitdir>/commondir`), anchored at
//!      the worktree's top, escaped as a gitignore pattern. Measured with git 2.56: the linked gitdir's own
//!      `info/exclude` is inert, so a writer targeting `RepoConfig.git_dir` leaves the folder untracked and reddens
//!      these rows.
//!   B. an untrusted `.git` never gets a write outside the repository: `.git` a symlink, `info/` a symlink,
//!      `info/exclude` a symlink or a directory or read-only, and a git dir with no `info/` all leave a mount that
//!      HOLDS with no error. The write is best-effort: it never follows a link, never creates `info/`, and never
//!      refuses a mount.
//!   C. `create` adopts nothing and leaves nothing: an existing session folder is `Exists` with the tree byte-unchanged;
//!      a create that fails part-way removes only what that call made; on an `ro` mount it is `EROFS`; with no
//!      `uploads` it is `BadRequest`.
//!   D. the session folder is never reached through a link: `window-ml-files` or `window-ml-files/<c>` a symlink or a
//!      file is `MountRefused` on create and on remount, and nothing is made through it.
//!   E. a remount remakes a missing `attached/` or `agent/`, empty, and refuses a link, a file or a dangling link in
//!      either place (`MountRefused`), with the link's target unchanged.
//!   F. `uploads` is exactly `window-ml-files/<one component>` whenever it is given, on create and on remount.
//!   G. without `create`, a missing folder is `FolderGone`; a workspace that is not a repository gets no write and no
//!      error; the hello advertises `sessionFolders`.
//!
//! Failing-first the Rust way: the branch holds no code yet, so every row is `#[ignore = ...]` and CI stays green. The
//! fixer removes the attribute as each property holds; an ignored row is a row that has not been answered.
//!
//! Four rows already hold on this branch, because no create runs at all yet; they are regression guards for what must
//! survive the change, not failing-first rows: `a_create_that_fails_part_way_removes_only_what_it_made`,
//! `a_window_ml_files_that_is_a_link_or_a_file_is_refused_and_nothing_is_made_through_it`,
//! `a_remount_does_not_follow_a_link_named_like_the_session_folder`, and
//! `a_workspace_that_is_not_a_repository_gets_no_write_and_no_error`.
//!
//! WHAT THIS FILE CANNOT ROW (named so the next reader does not look for it):
//!   - A gitfile (`gitdir: <path>`) pointing at a directory OUTSIDE the repository that is nevertheless a git dir by
//!     shape: a linked worktree's gitdir is itself outside the worktree's directory, so no shape test separates the
//!     legitimate case from a hostile one. The host follows the workspace's own declaration, as git does. What is
//!     rowed instead (B): a git dir with no `info/` gets no write, so a gitfile cannot make the host create a
//!     directory outside the repository.
//!   - A create that fails AFTER `attached/` was made, with `agent/` next: with a fresh folder the host owns, POSIX
//!     gives no deterministic failure between the two mkdirats. The reachable partial is rowed (C), after the call
//!     made `window-ml-files/`. The unreachable one is the builder's own unit test in `src/mounts.rs`, behind a
//!     `#[cfg(test)]` hook that fails the next mkdirat, not a row here.
//!   - Whether `info/exclude` is CREATED when `info/` exists and the file does not: the builder's call
//!     (O_CREAT|O_EXCL|O_NOFOLLOW). It is not a write outside the repository, so no row asserts either way.
//!   - The hub: mounts are native-only, so `sessionFolders` over a hub session is a protocol row, not this binary's.
//!   - Escaping every gitignore metacharacter: the row pins `[` (the one a workspace name carries in practice). A
//!     name with `!`, `#`, a trailing space or a backslash is the same code path; the pattern is asserted only through
//!     `git check-ignore`, never by reading the line.
//!
//! Harness: the built `wmlhost` over native messaging, as tests/mounts.rs drives it (copied, not shared: integration
//! test binaries do not see each other's modules).

use std::io::{Read, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};

/// A refusal as the host sent it.
type Refused = Value;

struct Host {
    _state: tempfile::TempDir,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    seq: u64,
}

impl Host {
    fn start(home: &Path) -> Host {
        let state = tempfile::tempdir().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_wmlhost"))
            .env("WMLHOST_STATE_DIR", state.path().join("owners"))
            .env("HOME", home)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("wmlhost starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Host { _state: state, child, stdin, stdout, seq: 0 }
    }

    fn recv(&mut self) -> Value {
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).expect("a frame from the host");
        let mut b = vec![0u8; u32::from_ne_bytes(len) as usize];
        self.stdout.read_exact(&mut b).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    fn raw(&mut self, name: &str, args: Value) -> Result<Value, Refused> {
        self.seq += 1;
        let seq = self.seq;
        let b = serde_json::to_vec(&json!({ "seq": seq, "call": name, "args": args })).unwrap();
        let w = self.stdin.as_mut().unwrap();
        w.write_all(&(b.len() as u32).to_ne_bytes()).unwrap();
        w.write_all(&b).unwrap();
        w.flush().unwrap();
        loop {
            let m = self.recv();
            if m.get("event").is_some() {
                continue;
            }
            assert_eq!(m["seq"], json!(seq));
            return match m.get("error") {
                Some(e) => Err(e.clone()),
                None => Ok(m["value"].clone()),
            };
        }
    }

    fn ok(&mut self, name: &str, args: Value) -> Value {
        self.raw(name, args).unwrap_or_else(|e| panic!("{name} failed: {e}"))
    }

    fn close(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

/// A directory under the build's temp dir: mounts live there because `tempdir()` is `/tmp` on Linux, which `mount`
/// refuses as reserved.
fn tmp() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

/// A host configured with one root, and a project directory inside it (the root's real path: mounts compare realpaths).
struct Env {
    _tmp: tempfile::TempDir,
    _home: tempfile::TempDir,
    root: PathBuf,
    proj: PathBuf,
    h: Host,
}

impl Env {
    fn new() -> Env {
        let (root_dir, root) = tmp();
        let (home, home_p) = tmp();
        let proj = root.join("proj");
        std::fs::create_dir(&proj).unwrap();
        // A fixture repository of its own: `CARGO_TARGET_TMPDIR` is inside this checkout, which IS a repository, so a
        // create's exclude line would otherwise land in the checkout's `.git/info/exclude` on every run. Best-effort:
        // with no git, the host writes no line either.
        let _ = Command::new("git").args(["init", "-q"]).current_dir(&proj).output();
        let h = Env::host(&home_p, &root);
        Env { _tmp: root_dir, _home: home, root, proj, h }
    }

    fn host(home: &Path, root: &Path) -> Host {
        let mut h = Host::start(home);
        h.ok("configure", json!({ "roots": [root], "sandbox": false }));
        h
    }

    /// The project path, owned, so a call can borrow it while the Env is borrowed mutably.
    fn proj(&self) -> PathBuf {
        self.proj.clone()
    }

    /// `mount`, with `create` and `uploads` as given; the id.
    fn mount(&mut self, s: &str, p: &Path, mode: &str, uploads: Option<&str>, create: bool) -> String {
        self.h.ok("mount", mount_args(s, p, mode, uploads, create))["id"].as_str().unwrap().to_string()
    }

    fn mount_err(&mut self, s: &str, p: &Path, mode: &str, uploads: Option<&str>, create: bool) -> Refused {
        match self.h.raw("mount", mount_args(s, p, mode, uploads, create)) {
            Ok(v) => panic!("mount should have been refused, got {v}"),
            Err(e) => e,
        }
    }

    fn unmount(&mut self, s: &str, id: &str) {
        self.h.ok("unmount", json!({ "session": s, "mount": id }));
    }

    fn stat(&mut self, s: &str, m: &str, path: &str) -> Value {
        self.h.ok("stat", json!({ "mount": m, "session": s, "path": path }))
    }
}

fn mount_args(s: &str, p: &Path, mode: &str, uploads: Option<&str>, create: bool) -> Value {
    let mut a = json!({ "session": s, "path": p, "mode": mode });
    if let Some(u) = uploads {
        a["uploads"] = json!(u);
    }
    if create {
        a["create"] = json!(true);
    }
    a
}

fn code_of(e: &Refused) -> &str {
    e["code"].as_str().unwrap()
}

/// The whole tree under `root`, without the lines that contain `skip`: one line per node, bytes included, so
/// "byte-unchanged" is one comparison.
fn tree_sans(root: &Path, skip: &str) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            let md = std::fs::symlink_metadata(&p).unwrap();
            if md.file_type().is_symlink() {
                out.push(format!("l {rel} -> {}", std::fs::read_link(&p).unwrap().display()));
            } else if md.is_dir() {
                out.push(format!("d {rel}"));
                walk(base, &p, out);
            } else {
                out.push(format!("f {rel} {:?}", std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.retain(|l| !l.contains(skip));
    out
}

fn tree(root: &Path) -> Vec<String> {
    tree_sans(root, "")
}

fn tree_equal(before: &[String], root: &Path, why: &str) {
    tree_equal_sans(before, root, "", why);
}

fn tree_equal_sans(before: &[String], root: &Path, skip: &str, why: &str) {
    let after = tree_sans(root, skip);
    assert!(before == after, "{}: {why}\n before {before:?}\n after  {after:?}", root.display());
}

// --- git fixtures ---

/// The `-c` flags every fixture command carries. `maintenance.auto` and `gc.auto` stop git 2.56 writing `.git`
/// behind a row's back; `protocol.file.allow` lets a worktree be linked to a local path.
const GIT_FIXTURE: &[&str] = &[
    "-c",
    "user.name=t",
    "-c",
    "user.email=t@t",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "maintenance.auto=false",
    "-c",
    "gc.auto=0",
    "-c",
    "init.defaultBranch=main",
    "-c",
    "advice.detachedHead=false",
    "-c",
    "protocol.file.allow=always",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
];

/// git in `dir`; its success and its trimmed stdout (the rows that read `check-ignore` need the failure too).
fn git_out(dir: &Path, args: &[&str]) -> (bool, String) {
    let mut v: Vec<&str> = GIT_FIXTURE.to_vec();
    v.extend_from_slice(args);
    let out = Command::new("git")
        .args(&v)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git(dir: &Path, args: &[&str]) -> String {
    let (ok, out) = git_out(dir, args);
    assert!(ok, "git {args:?} in {} failed", dir.display());
    out
}

fn have_git() -> bool {
    Command::new("git").arg("--version").output().is_ok()
}

/// A repository with one commit, at `root`, canonicalized.
fn repo_at(root: &Path) -> PathBuf {
    std::fs::create_dir_all(root).unwrap();
    git(root, &["init", "-q"]);
    std::fs::write(root.join("a.txt"), "one\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "c"]);
    root.canonicalize().unwrap()
}

/// The directory git reads `info/exclude` from for the worktree at `dir`: `git rev-parse --git-common-dir`.
fn common_dir(dir: &Path) -> PathBuf {
    let p = PathBuf::from(git(dir, &["rev-parse", "--git-common-dir"]));
    let p = if p.is_absolute() { p } else { dir.join(p) };
    p.canonicalize().unwrap()
}

/// Whether git ignores `path` relative to `dir`, and the file `check-ignore -v` names as the source.
fn ignored(dir: &Path, path: &str) -> Option<PathBuf> {
    let (ok, out) = git_out(dir, &["check-ignore", "-v", "--", path]);
    if !ok {
        return None;
    }
    let (meta, _) = out.split_once('\t')?;
    // `check-ignore` prints its source relative to the PROCESS cwd (`.git/info/exclude` for a main repository), so a
    // bare `canonicalize` would resolve it against whatever directory the test binary happens to run in.
    let p = PathBuf::from(meta.rsplit_once(':')?.0.rsplit_once(':')?.0);
    let p = if p.is_absolute() { p } else { dir.join(p) };
    p.canonicalize().ok()
}

/// The non-comment, non-blank lines of an exclude file.
fn exclude_entries(file: &Path) -> Vec<String> {
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

/// The folder a create made, with both subdirectories present and empty.
fn assert_folder_created(root: &Path, uploads: &str) {
    let dir = root.join(uploads);
    for sub in ["attached", "agent"] {
        let p = dir.join(sub);
        let md = std::fs::symlink_metadata(&p).unwrap_or_else(|_| panic!("{} was not made", p.display()));
        assert!(md.is_dir(), "{} is not a directory", p.display());
        assert_eq!(std::fs::read_dir(&p).unwrap().count(), 0, "{} is not empty", p.display());
    }
}

const S: &str = "s1";
const UP: &str = "window-ml-files/s1";

// --- A. the exclude line lands where git reads it ---

#[test]
#[ignore = "H16a: mount `create` and the exclude writer are not built yet"]
fn a_create_in_a_worktree_excludes_the_folder_where_git_reads_it() {
    if !have_git() {
        return;
    }
    let mut e = Env::new();
    let main = repo_at(&e.root.join("main"));
    let wt = e.root.join("wt");
    git(&main, &["worktree", "add", "-q", wt.to_str().unwrap(), "-b", "b"]);
    let wt = wt.canonicalize().unwrap();
    let exclude = common_dir(&wt).join("info/exclude");
    let before = std::fs::read_to_string(&exclude).unwrap();
    assert!(!before.lines().any(|l| l.trim_end() == "/window-ml-files/"), "the fixture already excludes it");

    e.mount(S, &wt, "rw", Some(UP), true);
    assert_folder_created(&wt, "window-ml-files/s1");

    let source = ignored(&wt, "window-ml-files").expect("git does not ignore window-ml-files in the worktree");
    assert_eq!(
        source,
        exclude.canonicalize().unwrap(),
        "git reads the exclude from the common dir, not the linked gitdir: `check-ignore -v` names the file it read"
    );
    let after = std::fs::read_to_string(&exclude).unwrap();
    assert!(after.starts_with(&before), "the exclude file was not appended to");
    assert_eq!(after.lines().filter(|l| l.trim_end() == "/window-ml-files/").count(), 1, "one line: {after:?}");
    let status = git(&wt, &["status", "--porcelain"]);
    assert!(!status.contains("window-ml-files"), "the folder must not show up as untracked: {status}");
    e.h.close();
}

#[test]
#[ignore = "H16a: the exclude line's content is not built yet"]
fn the_exclude_line_names_the_folder_from_the_worktree_top() {
    if !have_git() {
        return;
    }
    let mut e = Env::new();
    let repo = repo_at(&e.root.join("w"));
    let sub = repo.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    e.mount(S, &sub, "rw", Some(UP), true);
    assert_folder_created(&sub, "window-ml-files/s1");
    let exclude = common_dir(&repo).join("info/exclude");
    assert_eq!(
        ignored(&repo, "sub/window-ml-files"),
        Some(exclude.canonicalize().unwrap()),
        "a line anchored at the repo top must ignore a mount in a subdirectory too: {:?}",
        exclude_entries(&exclude)
    );
    let status = git(&repo, &["status", "--porcelain"]);
    assert!(!status.contains("window-ml-files"), "the folder must not show up as untracked: {status}");
    e.h.close();

    // A component with a gitignore metacharacter is escaped, or the line matches nothing.
    let mut e = Env::new();
    let repo = repo_at(&e.root.join("w"));
    let weird = repo.join("a[b");
    std::fs::create_dir_all(&weird).unwrap();
    e.mount(S, &weird, "rw", Some(UP), true);
    assert_folder_created(&weird, "window-ml-files/s1");
    let exclude = common_dir(&repo).join("info/exclude");
    assert!(
        ignored(&repo, "a[b/window-ml-files").is_some(),
        "an unescaped `[` in the path makes the line match nothing: {:?}",
        exclude_entries(&exclude)
    );
    e.h.close();
}

#[test]
#[ignore = "H16a: the exclude writer is not built yet"]
fn a_remount_writes_no_exclude_line_even_after_the_line_was_removed() {
    if !have_git() {
        return;
    }
    let mut e = Env::new();
    let repo = repo_at(&e.root.join("w"));
    let exclude = common_dir(&repo).join("info/exclude");
    let m = e.mount(S, &repo, "rw", Some(UP), true);
    assert!(std::fs::read_to_string(&exclude).unwrap().contains("/window-ml-files/"), "the create wrote no line");
    e.unmount(S, &m);

    // The person takes the line out. A remount is not a create: it must not put it back.
    let text = std::fs::read_to_string(&exclude).unwrap();
    let stripped: String =
        text.lines().filter(|l| l.trim_end() != "/window-ml-files/").map(|l| format!("{l}\n")).collect();
    std::fs::write(&exclude, &stripped).unwrap();
    let m = e.mount(S, &repo, "rw", Some(UP), false);
    assert_eq!(std::fs::read_to_string(&exclude).unwrap(), stripped, "a remount re-added the exclude line");
    assert!(ignored(&repo, "window-ml-files").is_none());
    e.unmount(S, &m);

    // And the folder gone: a remount without create is `FolderGone` and leaves the exclude file alone.
    std::fs::remove_dir_all(repo.join("window-ml-files")).unwrap();
    let before = std::fs::read(&exclude).unwrap();
    let err = e.mount_err(S, &repo, "rw", Some(UP), false);
    assert_eq!(code_of(&err), "FolderGone");
    assert_eq!(std::fs::read(&exclude).unwrap(), before, "a refused remount wrote the exclude file");
    e.h.close();
}

// --- B. an untrusted .git gets no write outside the repository ---

#[test]
#[ignore = "H16a: create writes no exclude line yet"]
fn a_dotgit_symlink_gets_no_write_and_the_mount_holds() {
    if !have_git() {
        return;
    }
    let mut e = Env::new();
    let outside = e.root.join("outside");
    std::fs::create_dir_all(outside.join("info")).unwrap();
    std::fs::write(outside.join("info/exclude"), "# sentinel\n").unwrap();
    let w = e.root.join("w");
    std::fs::create_dir(&w).unwrap();
    symlink(&outside, w.join(".git")).unwrap();
    let before = tree(&outside);

    e.mount(S, &w, "rw", Some(UP), true);
    assert_folder_created(&w, "window-ml-files/s1");
    tree_equal(&before, &outside, "a write went through a symlinked .git");
    e.h.close();
}

#[test]
#[ignore = "H16a: create writes no exclude line yet"]
fn an_info_that_leads_out_of_the_repository_gets_no_write_and_the_mount_holds() {
    if !have_git() {
        return;
    }
    let mut e = Env::new();
    let repo = repo_at(&e.root.join("w"));
    let outside = e.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::rename(repo.join(".git/info"), outside.join("info")).unwrap();
    symlink(outside.join("info"), repo.join(".git/info")).unwrap();
    let before = tree(&outside);
    e.mount(S, &repo, "rw", Some(UP), true);
    assert_folder_created(&repo, "window-ml-files/s1");
    tree_equal(&before, &outside, "a write followed a symlinked info/");
    e.h.close();
}

#[test]
#[ignore = "H16a: create writes no exclude line yet"]
fn an_exclude_that_is_a_link_a_directory_or_read_only_gets_no_write_and_the_mount_holds() {
    if !have_git() {
        return;
    }
    // `info/exclude` a symlink to a file outside the repository.
    let mut e = Env::new();
    let repo = repo_at(&e.root.join("w"));
    let outside = e.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("exclude"), "# sentinel\n").unwrap();
    std::fs::remove_file(repo.join(".git/info/exclude")).unwrap();
    symlink(outside.join("exclude"), repo.join(".git/info/exclude")).unwrap();
    let before = tree(&outside);
    e.mount(S, &repo, "rw", Some(UP), true);
    assert_folder_created(&repo, "window-ml-files/s1");
    tree_equal(&before, &outside, "a write followed a symlinked info/exclude");
    e.h.close();

    // `info/exclude` a directory: appending cannot work, and it is not a reason to refuse the mount.
    let mut e = Env::new();
    let repo = repo_at(&e.root.join("w"));
    std::fs::remove_file(repo.join(".git/info/exclude")).unwrap();
    std::fs::create_dir(repo.join(".git/info/exclude")).unwrap();
    e.mount(S, &repo, "rw", Some(UP), true);
    assert_folder_created(&repo, "window-ml-files/s1");
    e.h.close();

    // A read-only exclude, as a person may have left it: nothing written, and the mount holds.
    let mut e = Env::new();
    let repo = repo_at(&e.root.join("w"));
    let exclude = repo.join(".git/info/exclude");
    let before = std::fs::read(&exclude).unwrap();
    std::fs::set_permissions(&exclude, std::os::unix::fs::PermissionsExt::from_mode(0o444)).unwrap();
    e.mount(S, &repo, "rw", Some(UP), true);
    assert_eq!(std::fs::read(&exclude).unwrap(), before, "a read-only exclude was written");
    assert_folder_created(&repo, "window-ml-files/s1");
    e.h.close();
}

#[test]
#[ignore = "H16a: create writes no exclude line yet"]
fn a_git_dir_with_no_info_gets_no_write_and_no_info_is_created() {
    // A gitfile that points at a directory outside the repository: with no `info/` inside, the writer must neither
    // append nor create one, which is what keeps a hostile gitfile from making the host write anywhere it likes.
    let mut e = Env::new();
    let outside = e.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let w = e.root.join("w");
    std::fs::create_dir(&w).unwrap();
    std::fs::write(w.join(".git"), format!("gitdir: {}\n", outside.display())).unwrap();
    let before = tree(&outside);

    e.mount(S, &w, "rw", Some(UP), true);
    assert_folder_created(&w, "window-ml-files/s1");
    tree_equal(&before, &outside, "the writer made info/ in a git dir outside the repository");
    e.h.close();
}

// --- C. create adopts nothing and leaves nothing ---

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn create_over_an_existing_session_folder_is_exists_and_touches_nothing() {
    let mut e = Env::new();
    let dir = e.proj.join(UP);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("keep.txt"), "kept\n").unwrap();
    let before = tree(&e.proj);

    let proj = e.proj();
    let err = e.mount_err(S, &proj, "rw", Some(UP), true);
    assert_eq!(code_of(&err), "Exists");
    tree_equal(&before, &e.proj, "an Exists create wrote into the folder");

    // The folder is still mountable by an explicit remount, which is what makes it the session folder: the create did
    // not adopt it, it only refused to take it over.
    let m = e.mount(S, &proj, "rw", Some(UP), false);
    assert_eq!(std::fs::read_to_string(dir.join("keep.txt")).unwrap(), "kept\n");
    assert_eq!(e.stat(S, &m, UP)["kind"], json!("dir"));
    e.h.close();
}

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn a_create_that_fails_part_way_removes_only_what_it_made() {
    let mut e = Env::new();
    // `window-ml-files/` absent, and a session component one component but longer than NAME_MAX, so mkdirat fails
    // after the call has made `window-ml-files/`.
    let up = format!("window-ml-files/{}", "a".repeat(300));
    let proj = e.proj();
    let before = tree(&e.proj);
    let err = e.mount_err(S, &proj, "rw", Some(&up), true);
    assert!(matches!(code_of(&err), "Failed" | "BadRequest" | "MountRefused"), "{err}");
    tree_equal(&before, &e.proj, "the refused create left window-ml-files/ behind");

    // The same failure with `window-ml-files/` already holding another session's folder: that folder is not removed.
    std::fs::create_dir_all(e.proj.join("window-ml-files/other")).unwrap();
    std::fs::write(e.proj.join("window-ml-files/other/x"), "x").unwrap();
    let before = tree(&e.proj);
    e.mount_err(S, &proj, "rw", Some(&up), true);
    tree_equal(&before, &e.proj, "the refused create removed a directory it did not make");
    e.h.close();
}

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn a_create_on_a_read_only_mount_is_erofs_and_makes_nothing() {
    let mut e = Env::new();
    let proj = e.proj();
    let before = tree(&e.proj);
    let err = e.mount_err(S, &proj, "ro", Some(UP), true);
    assert_eq!(code_of(&err), "EROFS", "create is a write, as every write on an ro mount is");
    tree_equal(&before, &e.proj, "an ro create wrote");
    e.h.close();
}

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn a_create_with_no_uploads_is_bad_request_and_makes_nothing() {
    let mut e = Env::new();
    let proj = e.proj();
    let before = tree(&e.proj);
    let err = e.mount_err(S, &proj, "rw", None, true);
    assert_eq!(code_of(&err), "BadRequest", "a create names the folder it makes");
    tree_equal(&before, &e.proj, "a create with no uploads wrote");
    e.h.close();
}

// --- D. the session folder is never reached through a link ---

#[test]
#[ignore = "H16a: the uploads shape and `create` are not built yet"]
fn a_window_ml_files_that_is_a_link_or_a_file_is_refused_and_nothing_is_made_through_it() {
    // A symlink: the target holds a folder of the session's name, so following it would adopt one.
    let mut e = Env::new();
    let outside = e.root.join("outside");
    std::fs::create_dir_all(outside.join("s1")).unwrap();
    std::fs::write(outside.join("s1/x"), "x").unwrap();
    symlink(&outside, e.proj.join("window-ml-files")).unwrap();
    let before = tree(&outside);
    let proj = e.proj();
    let err = e.mount_err(S, &proj, "rw", Some(UP), true);
    assert_eq!(code_of(&err), "MountRefused");
    tree_equal(&before, &outside, "a create went through a symlinked window-ml-files");
    // The same on a remount, which must not accept the link as the folder either.
    let err = e.mount_err(S, &proj, "rw", Some(UP), false);
    assert_eq!(code_of(&err), "MountRefused");
    tree_equal(&before, &outside, "a remount went through a symlinked window-ml-files");
    e.h.close();

    // Not a directory at all.
    let mut e = Env::new();
    std::fs::write(e.proj.join("window-ml-files"), "not a folder\n").unwrap();
    let before = tree(&e.proj);
    let proj = e.proj();
    let err = e.mount_err(S, &proj, "rw", Some(UP), true);
    assert_eq!(code_of(&err), "MountRefused");
    let err = e.mount_err(S, &proj, "rw", Some(UP), false);
    assert_eq!(code_of(&err), "MountRefused");
    tree_equal(&before, &e.proj, "a file was replaced");
    e.h.close();
}

#[test]
#[ignore = "H16a: the uploads shape is not built yet"]
fn a_remount_does_not_follow_a_link_named_like_the_session_folder() {
    let mut e = Env::new();
    let outside = e.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("x"), "x").unwrap();
    std::fs::create_dir_all(e.proj.join("window-ml-files")).unwrap();
    symlink(&outside, e.proj.join(UP)).unwrap();
    let before = tree(&outside);
    let proj = e.proj();
    let err = e.mount_err(S, &proj, "rw", Some(UP), false);
    assert_eq!(code_of(&err), "MountRefused", "the link is not the folder");
    tree_equal(&before, &outside, "a remount wrote through the link");
    assert!(std::fs::symlink_metadata(e.proj.join(UP)).unwrap().file_type().is_symlink());
    e.h.close();

    // A regular file under the recorded name is not the folder either.
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join("window-ml-files")).unwrap();
    std::fs::write(e.proj.join(UP), "not a folder\n").unwrap();
    let proj = e.proj();
    let err = e.mount_err(S, &proj, "rw", Some(UP), false);
    assert_eq!(code_of(&err), "MountRefused");
    e.h.close();
}

// --- E. a remount remakes a missing attached/ or agent/ ---

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn a_remount_remakes_a_missing_attached_or_agent_empty() {
    let mut e = Env::new();
    let proj = e.proj();
    let dir = e.proj.join(UP);
    let mut m = e.mount(S, &proj, "rw", Some(UP), true);
    for sub in ["attached", "agent"] {
        e.unmount(S, &m);
        std::fs::remove_dir(dir.join(sub)).unwrap();
        m = e.mount(S, &proj, "rw", Some(UP), false);
        let p = dir.join(sub);
        assert!(std::fs::symlink_metadata(&p).unwrap().is_dir(), "{} was not remade", p.display());
        assert_eq!(std::fs::read_dir(&p).unwrap().count(), 0, "{} is not empty", p.display());
    }
    e.unmount(S, &m);
    e.h.close();
}

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn a_read_only_remount_that_would_remake_attached_is_erofs_and_makes_nothing() {
    let mut e = Env::new();
    // The folder by hand, so it is a remount and not a create: `attached/` missing, `agent/` there.
    std::fs::create_dir_all(e.proj.join(UP).join("agent")).unwrap();
    let proj = e.proj();
    let before = tree(&e.proj);
    let err = e.mount_err(S, &proj, "ro", Some(UP), false);
    assert_eq!(code_of(&err), "EROFS", "a remake is a write; on an ro mount it is refused, not done quietly");
    tree_equal(&before, &e.proj, "an ro remount wrote");

    // The control: with both there, the same read-only remount holds.
    std::fs::create_dir(e.proj.join(UP).join("attached")).unwrap();
    let m = e.mount(S, &proj, "ro", Some(UP), false);
    e.unmount(S, &m);
    e.h.close();
}

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn a_remount_refuses_a_link_a_file_or_a_dangling_link_where_attached_or_agent_belongs() {
    for sub in ["attached", "agent"] {
        for shape in ["symlink", "dangling", "file"] {
            let mut e = Env::new();
            let proj = e.proj();
            let dir = e.proj.join(UP);
            let m = e.mount(S, &proj, "rw", Some(UP), true);
            e.unmount(S, &m);
            std::fs::remove_dir(dir.join(sub)).unwrap();
            let outside = e.root.join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            let before = tree(&outside);
            match shape {
                "symlink" => symlink(&outside, dir.join(sub)).unwrap(),
                "dangling" => symlink(outside.join("missing"), dir.join(sub)).unwrap(),
                _ => std::fs::write(dir.join(sub), "not a folder\n").unwrap(),
            }
            let err = e.mount_err(S, &proj, "rw", Some(UP), false);
            assert_eq!(code_of(&err), "MountRefused", "{sub} as a {shape}");
            tree_equal(&before, &outside, &format!("{sub} as a {shape}: something was made through it"));
            assert!(!outside.join("missing").exists(), "{sub} as a dangling link: its target was created");
            e.h.close();
        }
    }
}

// --- F. the uploads shape ---

#[test]
#[ignore = "H16a: the uploads shape is not built yet"]
fn uploads_is_exactly_window_ml_files_and_one_component_whenever_it_is_given() {
    let bad = [
        "",
        "window-ml-files",
        "window-ml-files/",
        "/window-ml-files/s1",
        "window-ml-files//s1",
        "window-ml-files/s1/x",
        "window-ml-files/.",
        "window-ml-files/..",
        "window-ml-files/...",
        "window-ml-files/a\\b",
        "window-ml-files/a\u{0}b",
        "other/s1",
        "window-ml-files/./s1",
        "window-ml-files/../s1",
    ];
    for create in [true, false] {
        let mut e = Env::new();
        // A remount needs the folder to exist, so that only the shape can be what decides; a create must not find
        // one, or it is the Exists case and the positive control below cannot be a real create.
        if !create {
            std::fs::create_dir_all(e.proj.join(UP).join("attached")).unwrap();
            std::fs::create_dir_all(e.proj.join(UP).join("agent")).unwrap();
        }
        let proj = e.proj();
        let before = tree(&e.proj);
        for u in bad {
            let err = e.mount_err(S, &proj, "rw", Some(u), create);
            assert_eq!(code_of(&err), "BadRequest", "uploads {u:?} with create {create}");
        }
        tree_equal(&before, &e.proj, "a BadRequest uploads made something");
        // The positive control: the one shape that is accepted, and with create it makes the folder itself.
        let m = e.mount(S, &proj, "rw", Some(UP), create);
        assert_folder_created(&e.proj, UP);
        e.unmount(S, &m);
        e.h.close();
    }
}

// --- G. the folder's absence, a workspace that is not a repo, and the hello ---

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn without_create_a_missing_folder_is_folder_gone() {
    let mut e = Env::new();
    let proj = e.proj();
    let before = tree(&e.proj);
    let err = e.mount_err(S, &proj, "rw", Some(UP), false);
    assert_eq!(code_of(&err), "FolderGone", "no folder, and no create");
    tree_equal(&before, &e.proj, "a refused remount wrote");
    e.h.close();

    // `window-ml-files/` there, the session's folder not: still gone, and nothing made.
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("window-ml-files")).unwrap();
    let proj = e.proj();
    let before = tree(&e.proj);
    let err = e.mount_err(S, &proj, "rw", Some(UP), false);
    assert_eq!(code_of(&err), "FolderGone");
    tree_equal(&before, &e.proj, "a refused remount made the session folder");
    e.h.close();
}

#[test]
#[ignore = "H16a: mount `create` is not built yet"]
fn a_workspace_that_is_not_a_repository_gets_no_write_and_no_error() {
    // A root inside no repository at all, so `gitconfig::inspect` walks up and finds none. `CARGO_TARGET_TMPDIR` is
    // inside this checkout, which is a repository, so the candidates are the system temp dir (unless it is `/tmp`,
    // which `mount` reserves) and then HOME, whose SUBdirectories are mountable ("mount a project inside it").
    let mut bases = vec![std::env::temp_dir()];
    if let Ok(h) = std::env::var("HOME") {
        bases.push(PathBuf::from(h));
    }
    let chosen = bases
        .into_iter()
        .filter(|b| b.exists())
        .filter(|b| b != Path::new("/tmp") && !b.starts_with("/tmp/"))
        .find(|b| !git_out(b, &["rev-parse", "--git-dir"]).0)
        .and_then(|b| tempfile::tempdir_in(&b).ok());
    let Some(root_dir) = chosen else {
        eprintln!("skipped: no temp directory outside a git repository");
        return;
    };
    let root = root_dir.path().canonicalize().unwrap();
    let proj = root.join("proj");
    std::fs::create_dir(&proj).unwrap();

    let (home, home_p) = tmp();
    let mut h = Host::start(&home_p);
    h.ok("configure", json!({ "roots": [root], "sandbox": false }));
    let before = tree_sans(&root, "window-ml-files");
    let m = h.ok("mount", json!({ "session": S, "path": proj, "mode": "rw", "uploads": UP, "create": true }));
    assert!(m["id"].as_str().unwrap().starts_with('m'));
    assert_folder_created(&proj, UP);
    tree_equal_sans(&before, &root, "window-ml-files", "a non-repository workspace got a write outside the folder");
    h.close();
    drop((root_dir, home));
}

#[test]
#[ignore = "H16a: the hello flag is not built yet"]
fn the_hello_advertises_session_folders_for_a_native_session() {
    let mut e = Env::new();
    let hello = e.h.ok("hello", json!({}));
    assert_eq!(hello["mounts"], json!(true), "session folders are mounts; the control");
    assert_eq!(hello["sessionFolders"], json!(true));
    e.h.close();
}
