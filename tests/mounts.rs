//! mounts.rs — drives the built `wmlhost` binary over native messaging framing through the mount calls (`mount`,
//! `stat`, `list`, `fetch`, `store`, `remove`, `rename`): what a mount refuses, the path rule, the basis a read and a
//! write compare, the uploads folder's `attached/`, and the git facts.

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::Engine;
use serde_json::{Value, json};

/// A refusal as the host sent it, `size` and `cap` of an `EFBIG` included.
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

    /// One call: the value, or the whole error object.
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

    /// The error code of a call that must be refused.
    fn code(&mut self, name: &str, args: Value) -> String {
        match self.raw(name, args) {
            Ok(v) => panic!("{name} should have been refused, got {v}"),
            Err(e) => e["code"].as_str().unwrap().to_string(),
        }
    }

    fn close(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

/// A host configured with one root, and a project directory inside it (the root's real path, mounts being compared by
/// realpath). The mounts live under the build's own temp directory: `tempdir()` is `/tmp` on Linux, which `mount`
/// refuses as reserved.
struct Env {
    _tmp: tempfile::TempDir,
    _home: tempfile::TempDir,
    root: PathBuf,
    proj: PathBuf,
    h: Host,
}

fn tmp() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

impl Env {
    fn new() -> Env {
        let (tmp, root) = tmp();
        let (home, home_p) = tmp_home();
        let proj = root.join("proj");
        std::fs::create_dir(&proj).unwrap();
        let mut h = Host::start(&home_p);
        h.ok("configure", json!({ "roots": [root], "sandbox": false }));
        Env { _tmp: tmp, _home: home, root, proj, h }
    }

    /// Mounts the project read-write for session `s`; the mount's id.
    fn mount(&mut self, s: &str) -> String {
        let p = self.proj.clone();
        self.mount_at(s, &p, "rw", None)
    }

    fn mount_at(&mut self, s: &str, p: &Path, mode: &str, uploads: Option<&str>) -> String {
        let mut a = json!({ "session": s, "path": p, "mode": mode });
        if let Some(u) = uploads {
            a["uploads"] = json!(u);
        }
        self.h.ok("mount", a)["id"].as_str().unwrap().to_string()
    }

    fn stat(&mut self, m: &str, path: &str) -> Value {
        self.h.ok("stat", json!({ "mount": m, "session": "s1", "path": path }))
    }

    fn basis(&mut self, m: &str, path: &str) -> Value {
        self.stat(m, path)["basis"].clone()
    }

    fn fetch(&mut self, m: &str, path: &str, basis: &Value, extra: Value) -> Result<Value, Refused> {
        let mut a = json!({ "mount": m, "session": "s1", "path": path, "basis": basis });
        merge(&mut a, extra);
        self.h.raw("fetch", a)
    }

    /// store + write + commit; the commit's outcome. `basis` is `Value::Null` for a new file.
    fn put(&mut self, m: &str, path: &str, basis: &Value, data: &[u8]) -> Result<Value, Refused> {
        let id = self.begin(m, path, basis, data)?;
        self.h.raw("commit", json!({ "id": id }))
    }

    /// store + write, up to the commit.
    fn begin(&mut self, m: &str, path: &str, basis: &Value, data: &[u8]) -> Result<String, Refused> {
        let f = self
            .h
            .raw("store", json!({ "mount": m, "session": "s1", "path": path, "size": data.len(), "basis": basis }))?;
        let id = f["id"].as_str().unwrap().to_string();
        assert!(id.starts_with('s'), "{f}");
        self.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(data) }));
        Ok(id)
    }

    fn code(&mut self, name: &str, args: Value) -> String {
        self.h.code(name, args)
    }
}

fn tmp_home() -> (tempfile::TempDir, PathBuf) {
    tmp()
}

fn merge(a: &mut Value, b: Value) {
    if let (Some(a), Value::Object(b)) = (a.as_object_mut(), b) {
        a.extend(b);
    }
}

fn b64(b: &[u8]) -> Value {
    json!({ "$bytes": base64::engine::general_purpose::STANDARD.encode(b) })
}

fn unb64(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD.decode(v["$bytes"].as_str().unwrap()).unwrap()
}

fn code_of(e: &Refused) -> &str {
    e["code"].as_str().unwrap()
}

/// The `.wmlhost-put-*` files directly in `dir`.
fn leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.starts_with(".wmlhost-put-"))
        .collect()
}

fn st(m: &str, path: &str) -> Value {
    json!({ "mount": m, "session": "s1", "path": path })
}

// --- hello ---

#[test]
fn hello_says_the_host_offers_mounts() {
    let e = Env::new();
    let mut h = e.h;
    assert_eq!(h.ok("hello", json!({}))["mounts"], json!(true));
    h.close();
}

// --- mounting ---

#[test]
fn a_project_directory_under_a_root_is_mounted_with_its_facts() {
    let mut e = Env::new();
    let f = e.h.ok("mount", json!({ "session": "s1", "path": e.proj, "mode": "rw" }));
    assert!(f["id"].as_str().unwrap().starts_with('m'), "{f}");
    assert_eq!(f["path"], json!(e.proj));
    assert_eq!(f["root"], json!(e.root));
    assert_eq!(f["mode"], json!("rw"));
    assert_eq!(f["uploads"], Value::Null);
    e.h.close();
}

#[test]
fn a_directory_outside_every_root_is_refused() {
    let mut e = Env::new();
    let (_d, outside) = tmp();
    let c = e.code("mount", json!({ "session": "s1", "path": outside, "mode": "rw" }));
    assert_eq!(c, "MountRefused");
    e.h.close();
}

#[test]
fn the_home_directory_a_missing_path_a_relative_path_and_a_reserved_prefix_are_refused() {
    let mut e = Env::new();
    // The home directory is refused even when a root holds it.
    let home = e._home.path().canonicalize().unwrap();
    e.h.ok("configure", json!({ "roots": [e.root, home], "sandbox": false }));
    let why = e.h.raw("mount", json!({ "session": "s1", "path": home, "mode": "rw" })).unwrap_err();
    assert_eq!(code_of(&why), "MountRefused");
    assert!(why["message"].as_str().unwrap().contains("home directory"), "{why}");
    let missing = e.root.join("nope");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": missing, "mode": "rw" })), "MountRefused");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": "proj", "mode": "rw" })), "BadRequest");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": "/tmp", "mode": "rw" })), "MountRefused");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": e.proj, "mode": "rwx" })), "BadRequest");
    e.h.close();
}

#[test]
fn a_directory_inside_a_mount_of_the_same_session_is_refused_and_allowed_in_another() {
    let mut e = Env::new();
    let nested = e.proj.join("sub");
    std::fs::create_dir(&nested).unwrap();
    e.mount("s1");
    assert_eq!(e.code("mount", json!({ "session": "s1", "path": nested, "mode": "rw" })), "MountRefused");
    assert_eq!(
        e.code("mount", json!({ "session": "s1", "path": e.root, "mode": "rw" })),
        "MountRefused",
        "above a mount of the session"
    );
    let other = e.mount_at("s2", &nested, "rw", None);
    assert!(other.starts_with('m'));
    e.h.close();
}

#[test]
fn an_uploads_folder_is_window_ml_files_and_one_name_and_a_remount_needs_it_there() {
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("window-ml-files")).unwrap();
    let c = e.code("mount", json!({ "session": "s1", "path": e.proj, "mode": "rw", "uploads": "window-ml-files" }));
    assert_eq!(c, "BadRequest");
    let c = e.code("mount", json!({ "session": "s1", "path": e.proj, "mode": "rw", "uploads": "absent" }));
    assert_eq!(c, "BadRequest");
    let c = e.code("mount", json!({ "session": "s1", "path": e.proj, "mode": "rw", "uploads": "window-ml-files/s1" }));
    assert_eq!(c, "FolderGone");
    std::fs::create_dir_all(e.proj.join("window-ml-files/s1/attached")).unwrap();
    let id = e.mount_at("s1", &e.proj.clone(), "rw", Some("window-ml-files/s1"));
    assert!(id.starts_with('m'));
    assert!(e.proj.join("window-ml-files/s1/agent").is_dir(), "a remount remakes a missing agent/");
    e.h.close();
}

#[test]
fn an_unmounted_id_is_gone_and_another_sessions_unmount_is_refused() {
    let mut e = Env::new();
    let m = e.mount("s1");
    assert_eq!(e.code("unmount", json!({ "mount": m, "session": "s2" })), "UnknownMount");
    e.h.ok("unmount", json!({ "mount": m, "session": "s1" }));
    assert_eq!(e.code("stat", st(&m, "")), "UnknownMount");
    assert_eq!(e.code("unmount", json!({ "mount": m, "session": "s1" })), "UnknownMount");
    e.h.close();
}

// --- the session check ---

#[test]
fn another_sessions_mount_id_reads_exactly_as_one_that_does_not_exist() {
    let mut e = Env::new();
    let m = e.mount("s1");
    let wrong = e.h.raw("stat", json!({ "mount": m, "session": "s2", "path": "" })).unwrap_err();
    let ghost = e.h.raw("stat", json!({ "mount": "m999", "session": "s2", "path": "" })).unwrap_err();
    assert_eq!(code_of(&wrong), "UnknownMount");
    assert_eq!(code_of(&ghost), "UnknownMount");
    let shape = |e: &Refused| e["message"].as_str().unwrap().replace(&m, "M").replace("m999", "M");
    assert_eq!(shape(&wrong), shape(&ghost), "the message does not tell the two apart");
    e.h.close();
}

// --- a replaced mount (H3) ---

#[test]
fn a_mount_whose_folder_was_moved_away_and_replaced_refuses_the_next_call() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "a").unwrap();
    let m = e.mount("s1");
    assert_eq!(e.stat(&m, "a.txt")["exists"], json!(true));
    std::fs::rename(&e.proj, e.root.join("proj-moved")).unwrap();
    std::fs::create_dir(&e.proj).unwrap();
    std::fs::write(e.proj.join("a.txt"), "impostor").unwrap();
    assert_eq!(e.code("stat", st(&m, "a.txt")), "MountReplaced");
    assert_eq!(e.code("list", st(&m, "")), "MountReplaced");
    e.h.close();
}

// --- the path rule ---

#[test]
fn a_path_that_could_leave_or_alias_the_mount_is_a_bad_request() {
    let mut e = Env::new();
    let m = e.mount("s1");
    for bad in ["../x", "/etc/passwd", "a\\b", "C:x", "a//b", "a/../b", "./a", "a/"] {
        assert_eq!(e.code("stat", st(&m, bad)), "BadRequest", "{bad:?}");
    }
    e.h.close();
}

#[test]
fn a_symlink_component_is_refused_and_a_final_symlink_is_reported_and_not_fetched() {
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("real")).unwrap();
    std::fs::write(e.proj.join("real/f.txt"), "hi").unwrap();
    symlink("real", e.proj.join("link")).unwrap();
    symlink("real/f.txt", e.proj.join("flink")).unwrap();
    let m = e.mount("s1");
    assert_eq!(e.code("stat", st(&m, "link/f.txt")), "IsSymlink");
    assert_eq!(e.code("list", st(&m, "link")), "IsSymlink");
    let f = e.stat(&m, "flink");
    assert_eq!((f["kind"].clone(), f["exists"].clone()), (json!("symlink"), json!(true)));
    let real = e.basis(&m, "real/f.txt");
    let r = e.fetch(&m, "flink", &real, json!({})).unwrap_err();
    assert!(r["code"].is_string(), "{r}");
    assert_ne!(code_of(&r), "EFBIG");
    // The listing shows it as a symlink too.
    let l = e.h.ok("list", st(&m, ""));
    let kinds: Vec<(String, String)> = l["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["name"].as_str().unwrap().into(), x["kind"].as_str().unwrap().into()))
        .collect();
    assert!(kinds.contains(&("flink".into(), "symlink".into())), "{kinds:?}");
    assert!(kinds.contains(&("real".into(), "dir".into())), "{kinds:?}");
    e.h.close();
}

#[test]
fn a_listing_is_paged_and_sorted() {
    let mut e = Env::new();
    for n in ["c", "a", "b"] {
        std::fs::write(e.proj.join(n), n).unwrap();
    }
    let m = e.mount("s1");
    let l = e.h.ok("list", json!({ "mount": m, "session": "s1", "path": "", "offset": 1, "limit": 1 }));
    assert_eq!((l["total"].clone(), l["more"].clone()), (json!(3), json!(true)));
    assert_eq!(l["entries"][0]["name"], json!("b"));
    assert_eq!(l["entries"][0]["size"], json!(1));
    let l = e.h.ok("list", json!({ "mount": m, "session": "s1", "path": "", "offset": 2 }));
    assert_eq!((l["entries"].as_array().unwrap().len(), l["more"].clone()), (1, json!(false)));
    e.h.close();
}

// --- reading ---

#[test]
fn a_file_is_read_with_the_basis_stat_gave() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "hello").unwrap();
    let m = e.mount("s1");
    let s = e.stat(&m, "a.txt");
    assert_eq!(
        (s["kind"].clone(), s["exists"].clone(), s["inMount"].clone()),
        (json!("file"), json!(true), json!(true))
    );
    assert_eq!(s["basis"]["size"], json!(5));
    assert!(s["basis"]["sha256"].is_string(), "a small file carries its hash: {s}");
    let r = e.fetch(&m, "a.txt", &s["basis"], json!({})).unwrap();
    assert_eq!(
        (unb64(&r["data"]), r["offset"].clone(), r["size"].clone(), r["eof"].clone()),
        (b"hello".to_vec(), json!(0), json!(5), json!(true))
    );
    e.h.close();
}

#[test]
fn a_file_over_the_diff_cap_has_a_basis_without_a_hash() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("big"), vec![1u8; (1 << 20) + 1]).unwrap();
    let m = e.mount("s1");
    let s = e.stat(&m, "big");
    assert_eq!(s["basis"]["size"], json!((1 << 20) + 1));
    assert!(s["basis"].get("sha256").is_none(), "{s}");
    e.h.close();
}

#[test]
fn a_fetch_without_the_basis_or_after_the_file_changed_is_changed_since_judged() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "hello").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let none = e.h.raw("fetch", st(&m, "a.txt")).unwrap_err();
    assert_eq!(code_of(&none), "ChangedSinceJudged");
    // Same size, different bytes: the hash (or the mtime) tells.
    std::fs::write(e.proj.join("a.txt"), "HELLO").unwrap();
    let r = e.fetch(&m, "a.txt", &b, json!({})).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    // A basis for a different file is not this file's.
    std::fs::write(e.proj.join("b.txt"), "HELLO").unwrap();
    let other = e.basis(&m, "b.txt");
    let r = e.fetch(&m, "a.txt", &other, json!({})).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    // A deleted file is changed too.
    std::fs::remove_file(e.proj.join("a.txt")).unwrap();
    let r = e.fetch(&m, "a.txt", &b, json!({})).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    e.h.close();
}

#[test]
fn a_fetch_over_the_cap_is_efbig_with_the_size_and_the_cap() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "0123456789").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let r = e.fetch(&m, "a.txt", &b, json!({ "cap": 4 })).unwrap_err();
    assert_eq!(code_of(&r), "EFBIG");
    assert_eq!((r["size"].clone(), r["cap"].clone()), (json!(10), json!(4)));
    e.h.close();
}

#[test]
fn a_large_file_is_read_in_two_chunks_that_reassemble() {
    let mut e = Env::new();
    let data: Vec<u8> = (0..600 * 1024u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(e.proj.join("big.bin"), &data).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "big.bin");
    let first = e.fetch(&m, "big.bin", &b, json!({})).unwrap();
    assert_eq!(first["eof"], json!(false));
    let got = unb64(&first["data"]);
    assert_eq!(got.len(), 512 * 1024, "one chunk is at most 512 KiB");
    let second = e.fetch(&m, "big.bin", &b, json!({ "offset": got.len() })).unwrap();
    assert_eq!(second["eof"], json!(true));
    let mut all = got;
    all.extend(unb64(&second["data"]));
    assert_eq!(all, data);
    e.h.close();
}

// --- writing ---

#[test]
fn a_new_file_is_stored_written_and_committed() {
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("d")).unwrap();
    let m = e.mount("s1");
    let c = e.put(&m, "d/new.txt", &Value::Null, b"fresh").unwrap();
    assert_eq!(c["size"], json!(5));
    assert!(c["sha256"].is_string(), "{c}");
    assert_eq!(std::fs::read(e.proj.join("d/new.txt")).unwrap(), b"fresh");
    assert!(leftovers(&e.proj.join("d")).is_empty());
    assert_eq!(e.code("store", json!({ "mount": m, "session": "s1", "path": "nodir/x", "size": 1 })), "NoParent");
    e.h.close();
}

#[test]
fn a_file_replaced_with_its_basis_keeps_its_permission_bits() {
    let mut e = Env::new();
    let f = e.proj.join("a.txt");
    std::fs::write(&f, "old").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    e.put(&m, "a.txt", &b, b"newer bytes").unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), b"newer bytes");
    assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o640);
    assert!(leftovers(&e.proj).is_empty());
    e.h.close();
}

#[test]
fn a_store_over_an_existing_file_without_its_basis_is_changed_since_judged() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "old").unwrap();
    let m = e.mount("s1");
    let r = e.h.raw("store", json!({ "mount": m, "session": "s1", "path": "a.txt", "size": 1 })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    // A basis for a file that is not there is just as stale.
    let r = e.put(&m, "gone.txt", &json!({ "dev": 1, "ino": 2, "size": 3, "mtimeNs": 4 }), b"x").unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    assert_eq!(std::fs::read(e.proj.join("a.txt")).unwrap(), b"old");
    e.h.close();
}

#[test]
fn a_file_changed_between_the_store_and_the_commit_is_left_alone_and_leaves_no_temp_file() {
    let mut e = Env::new();
    let f = e.proj.join("a.txt");
    std::fs::write(&f, "old").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let id = e.begin(&m, "a.txt", &b, b"mine").unwrap();
    std::fs::write(&f, "someone else's longer edit").unwrap();
    let r = e.h.raw("commit", json!({ "id": id })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    assert_eq!(std::fs::read(&f).unwrap(), b"someone else's longer edit");
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_file_that_appears_between_the_store_and_the_commit_is_not_overwritten() {
    let mut e = Env::new();
    let m = e.mount("s1");
    let id = e.begin(&m, "new.txt", &Value::Null, b"mine").unwrap();
    std::fs::write(e.proj.join("new.txt"), "theirs").unwrap();
    let r = e.h.raw("commit", json!({ "id": id })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged");
    assert_eq!(std::fs::read(e.proj.join("new.txt")).unwrap(), b"theirs");
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_read_only_mount_refuses_every_write_and_creates_nothing() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "old").unwrap();
    let p = e.proj.clone();
    let m = e.mount_at("s1", &p, "ro", None);
    let b = e.basis(&m, "a.txt");
    assert_eq!(e.code("store", json!({ "mount": m, "session": "s1", "path": "new.txt", "size": 1 })), "EROFS");
    assert_eq!(
        e.code("store", json!({ "mount": m, "session": "s1", "path": "a.txt", "size": 1, "basis": b })),
        "EROFS"
    );
    assert_eq!(e.code("remove", json!({ "mount": m, "session": "s1", "path": "a.txt", "basis": b })), "EROFS");
    let ren = json!({ "mount": m, "session": "s1", "from": "a.txt", "to": "b.txt", "basis": b });
    assert_eq!(e.code("rename", ren), "EROFS");
    assert!(!e.proj.join("new.txt").exists());
    assert!(leftovers(&e.proj).is_empty());
    assert_eq!(std::fs::read(e.proj.join("a.txt")).unwrap(), b"old");
    e.h.close();
}

#[test]
fn a_hard_linked_target_is_refused() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "old").unwrap();
    std::fs::hard_link(e.proj.join("a.txt"), e.proj.join("alias.txt")).unwrap();
    let m = e.mount("s1");
    let s = e.stat(&m, "a.txt");
    assert_eq!(s["hardLinked"], json!(true));
    let r = e.put(&m, "a.txt", &s["basis"], b"new").unwrap_err();
    assert_eq!(code_of(&r), "HardLinked");
    assert_eq!(std::fs::read(e.proj.join("alias.txt")).unwrap(), b"old");
    assert_eq!(std::fs::metadata(e.proj.join("a.txt")).unwrap().nlink(), 2);
    e.h.close();
}

#[test]
fn a_git_directory_and_a_roots_protected_name_are_protected() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(e.proj.join("sub/.GIT")).unwrap();
    let m = e.mount("s1");
    for p in [".git/hooks/pre-commit", "sub/.GIT/x", ".git/config"] {
        assert_eq!(e.stat(&m, p)["protected"], json!(true), "{p}");
        let c = e.code("store", json!({ "mount": m, "session": "s1", "path": p, "size": 1 }));
        assert_eq!(c, "Protected", "{p}");
    }
    assert!(!e.proj.join(".git/hooks/pre-commit").exists());
    assert_eq!(e.stat(&m, "sub")["protected"], json!(false));
    e.h.close();
}

// --- the uploads folder ---

fn uploads_env() -> (Env, String) {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join("window-ml-files/s1/attached")).unwrap();
    std::fs::write(e.proj.join("window-ml-files/s1/attached/in.txt"), "given").unwrap();
    std::fs::write(e.proj.join("window-ml-files/s1/out.txt"), "mine").unwrap();
    let p = e.proj.clone();
    let m = e.mount_at("s1", &p, "rw", Some("window-ml-files/s1"));
    (e, m)
}

#[test]
fn a_file_in_attached_is_marked_as_in_the_uploads_and_in_attached() {
    let (mut e, m) = uploads_env();
    let s = e.stat(&m, "window-ml-files/s1/attached/in.txt");
    assert_eq!((s["inAttached"].clone(), s["inUploads"].clone()), (json!(true), json!(true)));
    let s = e.stat(&m, "window-ml-files/s1/out.txt");
    assert_eq!((s["inAttached"].clone(), s["inUploads"].clone()), (json!(false), json!(true)));
    let s = e.stat(&m, "window-ml-files/s1/attached");
    assert_eq!(s["inAttached"], json!(true), "the folder itself");
    e.h.close();
}

#[test]
fn a_store_into_attached_is_refused_whatever_the_case_of_its_name() {
    let (mut e, m) = uploads_env();
    let r =
        e.h.raw("store", json!({ "mount": m, "session": "s1", "path": "window-ml-files/s1/attached/x", "size": 1 }));
    assert_eq!(code_of(&r.unwrap_err()), "InAttached");
    let b = e.basis(&m, "window-ml-files/s1/attached/in.txt");
    let r = e.put(&m, "window-ml-files/s1/attached/in.txt", &b, b"x").unwrap_err();
    assert_eq!(code_of(&r), "InAttached");
    assert_eq!(std::fs::read(e.proj.join("window-ml-files/s1/attached/in.txt")).unwrap(), b"given");
    if e.proj.join("window-ml-files/s1/Attached").exists() {
        let c =
            e.code("store", json!({ "mount": m, "session": "s1", "path": "window-ml-files/s1/Attached/x", "size": 1 }));
        assert_eq!(c, "InAttached", "a case-insensitive filesystem reaches attached/ by another spelling");
    }
    e.h.close();
}

#[test]
fn a_rename_into_or_out_of_attached_is_refused() {
    let (mut e, m) = uploads_env();
    let b = e.basis(&m, "window-ml-files/s1/attached/in.txt");
    let out = json!({ "mount": m, "session": "s1", "from": "window-ml-files/s1/attached/in.txt", "to": "window-ml-files/s1/moved.txt", "basis": b });
    assert_eq!(e.code("rename", out), "InAttached");
    let b = e.basis(&m, "window-ml-files/s1/out.txt");
    let into = json!({ "mount": m, "session": "s1", "from": "window-ml-files/s1/out.txt", "to": "window-ml-files/s1/attached/out.txt", "basis": b });
    assert_eq!(e.code("rename", into), "InAttached");
    assert!(e.proj.join("window-ml-files/s1/attached/in.txt").exists());
    assert!(e.proj.join("window-ml-files/s1/out.txt").exists());
    e.h.close();
}

#[test]
fn a_remove_in_attached_with_the_basis_is_allowed() {
    let (mut e, m) = uploads_env();
    let b = e.basis(&m, "window-ml-files/s1/attached/in.txt");
    let args = json!({ "mount": m, "session": "s1", "path": "window-ml-files/s1/attached/in.txt", "basis": b });
    e.h.ok("remove", args);
    assert!(!e.proj.join("window-ml-files/s1/attached/in.txt").exists());
    e.h.close();
}

// --- remove and rename ---

#[test]
fn a_remove_with_a_stale_basis_is_changed_since_judged_and_keeps_the_file() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "old").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    std::fs::write(e.proj.join("a.txt"), "different").unwrap();
    let c = e.code("remove", json!({ "mount": m, "session": "s1", "path": "a.txt", "basis": b }));
    assert_eq!(c, "ChangedSinceJudged");
    assert_eq!(e.code("remove", json!({ "mount": m, "session": "s1", "path": "a.txt" })), "ChangedSinceJudged");
    let b = e.basis(&m, "a.txt");
    e.h.ok("remove", json!({ "mount": m, "session": "s1", "path": "a.txt", "basis": b }));
    assert!(!e.proj.join("a.txt").exists());
    e.h.close();
}

#[test]
fn a_rename_onto_an_existing_name_is_exists_and_both_files_stay() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "A").unwrap();
    std::fs::write(e.proj.join("b.txt"), "B").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "a.txt");
    let c = e.code("rename", json!({ "mount": m, "session": "s1", "from": "a.txt", "to": "b.txt", "basis": b }));
    assert_eq!(c, "Exists");
    assert_eq!(std::fs::read(e.proj.join("a.txt")).unwrap(), b"A");
    assert_eq!(std::fs::read(e.proj.join("b.txt")).unwrap(), b"B");
    e.h.close();
}

#[test]
fn a_rename_across_subdirectories_moves_the_file() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join("x")).unwrap();
    std::fs::create_dir_all(e.proj.join("y")).unwrap();
    std::fs::write(e.proj.join("x/a.txt"), "A").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "x/a.txt");
    e.h.ok("rename", json!({ "mount": m, "session": "s1", "from": "x/a.txt", "to": "y/b.txt", "basis": b }));
    assert!(!e.proj.join("x/a.txt").exists());
    assert_eq!(std::fs::read(e.proj.join("y/b.txt")).unwrap(), b"A");
    let b = e.basis(&m, "y/b.txt");
    let c = e.code("rename", json!({ "mount": m, "session": "s1", "from": "y/b.txt", "to": "y/.git/c", "basis": b }));
    assert_eq!(c, "Protected");
    e.h.close();
}

// --- git facts ---

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_committed_file_is_git_undoable_until_it_is_edited_and_an_ignored_one_is_ignored() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipped: no git on PATH");
        return;
    }
    let mut e = Env::new();
    let p = e.proj.clone();
    git(&p, &["init", "-q"]);
    std::fs::write(p.join("tracked.txt"), "v1\n").unwrap();
    std::fs::write(p.join(".gitignore"), "*.log\n").unwrap();
    std::fs::write(p.join("noise.log"), "x").unwrap();
    git(&p, &["add", "tracked.txt", ".gitignore"]);
    git(&p, &["commit", "-q", "-m", "init"]);
    let m = e.mount("s1");
    let s = e.stat(&m, "tracked.txt");
    assert_eq!(s["gitUndoable"], json!(true), "{s}");
    assert_eq!(s["ignored"], json!(false));
    std::fs::write(p.join("tracked.txt"), "v2 edited\n").unwrap();
    let s = e.stat(&m, "tracked.txt");
    assert_eq!(s["gitUndoable"], json!(false), "{s}");
    let s = e.stat(&m, "noise.log");
    assert_eq!(s["ignored"], json!(true), "{s}");
    let s = e.stat(&m, "tracked.txt");
    assert_eq!(s["ignored"], json!(false));
    e.h.close();
}

// --- reconfigure ---

#[test]
fn a_reconfigure_with_a_root_that_no_longer_holds_the_mount_drops_it() {
    let mut e = Env::new();
    std::fs::write(e.proj.join("a.txt"), "a").unwrap();
    let m = e.mount("s1");
    let kept = e.h.ok("configure", json!({ "roots": [e.root], "sandbox": false }));
    assert!(kept["roots"].is_array());
    assert_eq!(e.stat(&m, "a.txt")["exists"], json!(true), "a root that still holds it keeps the mount");
    let (_d, elsewhere) = tmp();
    e.h.ok("configure", json!({ "roots": [elsewhere], "sandbox": false }));
    assert_eq!(e.code("stat", st(&m, "a.txt")), "UnknownMount");
    e.h.close();
}

// --- red team (e3, through the coordinator, rule 10, 2026-11-13) ---
//
// Two properties the suite above leaves to the store path alone, or to a root that stops holding the mount at all.
// Each was red against its own weakened guard, named on the test.

/// The brief's "a write reaching a root's protected names or any path with a `.git` component (case variants, a
/// symlink or a rename that lands there, a path spelled two ways)": `store` is pinned by
/// `a_git_directory_and_a_roots_protected_name_are_protected` and a rename into `.git` by
/// `a_rename_across_subdirectories_moves_the_file`; a deletion and the other end of a rename are not. A case
/// variant of the component must refuse too, on a case-sensitive filesystem as well, since the rule is the name.
/// Red with `remove`'s `self.protected(rel)` check deleted: `.git/config` is removed. Red with `rename`'s
/// `[from, to].find(|r| self.protected(r))` deleted: `a.txt` lands in `.GIT/hooks/`.
#[test]
fn redteam_a_remove_or_a_rename_through_a_git_component_or_a_protected_name_is_refused() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.proj.join(".git/hooks")).unwrap();
    std::fs::write(e.proj.join(".git/config"), "[core]").unwrap();
    std::fs::write(e.proj.join("a.txt"), "A").unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, ".git/config");
    let c = e.code("remove", json!({ "mount": m, "session": "s1", "path": ".git/config", "basis": b }));
    assert_eq!(c, "Protected", "a delete under .git");
    assert_eq!(std::fs::read(e.proj.join(".git/config")).unwrap(), b"[core]");
    let b = e.basis(&m, "a.txt");
    let to = ".GIT/hooks/pre-commit";
    let c = e.code("rename", json!({ "mount": m, "session": "s1", "from": "a.txt", "to": to, "basis": b }));
    assert_eq!(c, "Protected", "a rename into {to}");
    assert!(!e.proj.join(".git/hooks/pre-commit").exists(), "{to} was created");
    let b = e.basis(&m, ".git/config");
    let c = e.code("rename", json!({ "mount": m, "session": "s1", "from": ".git/config", "to": "config", "basis": b }));
    assert_eq!(c, "Protected", "a rename out of .git");
    assert_eq!(std::fs::read(e.proj.join(".git/config")).unwrap(), b"[core]");
    assert!(!e.proj.join("config").exists());
    e.h.close();
}

/// The brief's "a mount surviving a configure once its root is no longer the deepest root": the test above moves the
/// mount outside every root, so a retain that only asks "does SOME root hold it" passes it. Here a deeper root still
/// holds the mount, and the mount was checked against the shallower one (its protected names, its `root` field), so it
/// goes. Red with `configure`'s `put::root_of(&m.path, &roots) == Some(&m.root)` weakened to `.is_some()`: the mount
/// answers `stat` after the configure.
#[test]
fn redteam_a_mount_goes_when_a_reconfigure_makes_a_deeper_root_hold_it() {
    let mut e = Env::new();
    std::fs::create_dir_all(e.root.join("x")).unwrap();
    std::fs::write(e.root.join("x/a.txt"), "a").unwrap();
    let m = e.mount_at("s1", &e.root.join("x"), "rw", None);
    assert_eq!(e.stat(&m, "a.txt")["exists"], json!(true));
    e.h.ok("configure", json!({ "roots": [e.root, e.root.join("x")], "sandbox": false }));
    assert_eq!(
        e.code("stat", st(&m, "a.txt")),
        "UnknownMount",
        "a deeper root now holds the mount, so the one it was checked against is not its ceiling"
    );
    e.h.close();
}

// --- `/files` in a spawn's argv (window-ml FILE_ATTACHMENTS.md H9) ---

/// A spawn of `argv` in the project with `pathArgs`, naming the uploads mount `m` as `/files` when `files` is set.
fn spawn_args(e: &Env, m: &str, argv: &[&str], path_args: Value, files: bool) -> Value {
    let mut a = json!({ "argv": argv, "cwd": e.proj, "pathArgs": path_args });
    if files {
        a["files"] = json!({ "mount": m, "session": "s1" });
    }
    a
}

#[test]
fn hello_says_the_host_maps_files() {
    let mut h = Host::start(&tmp_home().1);
    assert_eq!(h.ok("hello", json!({}))["filesArgv"], json!(true));
    h.close();
}

#[test]
fn a_files_path_argument_and_the_cwd_are_mapped_to_the_uploads_folder_and_listed() {
    let (mut e, m) = uploads_env();
    let folder = e.proj.join("window-ml-files/s1");
    let argv = ["/bin/cp", "/files/attached/in.txt", "/files/copy.txt"];
    let a = spawn_args(&e, &m, &argv, json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]), true);
    let f = e.h.ok("spawn", a);
    let to = |r: &str| folder.join(r).to_string_lossy().into_owned();
    assert_eq!(f["argv"], json!(["/bin/cp", to("attached/in.txt"), to("copy.txt")]), "{f}");
    assert_eq!(
        f["files"],
        json!([{ "index": 1, "from": "/files/attached/in.txt", "to": to("attached/in.txt") },
               { "index": 2, "from": "/files/copy.txt", "to": to("copy.txt") }])
    );
    assert_eq!(f["paths"][0]["path"], json!(to("attached/in.txt")), "the mapped path's facts are the real file's");
    assert_eq!(f["paths"][0]["exists"], json!(true));
    // The part after `split`, and the cwd.
    let mut a = spawn_args(&e, &m, &["/bin/cat", "--out=/files/o.txt"], json!([{ "arg": 1, "split": "=" }]), true);
    a["cwd"] = json!("/files");
    let f = e.h.ok("spawn", a);
    assert_eq!(f["argv"][1], json!(format!("--out={}", to("o.txt"))));
    assert_eq!(f["cwd"]["path"], json!(folder));
    assert_eq!(f["files"][1], json!({ "index": "cwd", "from": "/files", "to": folder }));
    e.h.close();
}

#[test]
fn an_argument_the_worker_does_not_mark_as_a_path_is_never_mapped() {
    let (mut e, m) = uploads_env();
    let a = spawn_args(&e, &m, &["/bin/cat", "/files/x", "/files/y"], json!([{ "arg": 2 }]), true);
    let f = e.h.ok("spawn", a);
    assert_eq!(f["argv"][1], json!("/files/x"), "a pattern or a value stays as written");
    assert_ne!(f["argv"][2], json!("/files/y"));
    for a in ["/filesystem/x", "/files.txt", "files/x", "x/files/y"] {
        let f = e.h.ok("spawn", spawn_args(&e, &m, &["/bin/cat", a], json!([{ "arg": 1 }]), true));
        assert_eq!(f["argv"][1], json!(a), "{a} is not /files");
    }
    e.h.close();
}

#[test]
fn without_files_a_host_path_named_files_is_left_alone() {
    let (mut e, m) = uploads_env();
    let f = e.h.ok("spawn", spawn_args(&e, &m, &["/bin/cat", "/files/x"], json!([{ "arg": 1 }]), false));
    assert_eq!(f["argv"][1], json!("/files/x"));
    assert_eq!(f["files"], json!([]));
    e.h.close();
}

#[test]
fn a_files_path_that_would_leave_the_folder_after_mapping_is_refused() {
    let (mut e, m) = uploads_env();
    for a in ["/files/../out.txt", "/files/attached/../../x", "/files//x", "/files/./x", "/files/a\\b", "/files/..."] {
        let c = e.code("spawn", spawn_args(&e, &m, &["/bin/cat", a], json!([{ "arg": 1 }]), true));
        assert_eq!(c, "BadRequest", "{a}");
    }
    let mut a = spawn_args(&e, &m, &["/bin/cat"], json!([]), true);
    a["cwd"] = json!("/files/..");
    assert_eq!(e.code("spawn", a), "BadRequest", "the cwd too");
    e.h.close();
}

#[test]
fn a_written_path_in_attached_is_refused_by_either_name_and_a_read_one_is_not() {
    let (mut e, m) = uploads_env();
    let real = e.proj.join("window-ml-files/s1/attached/new.txt").to_string_lossy().into_owned();
    for (to, files) in [("/files/attached/new.txt", true), (real.as_str(), false), (real.as_str(), true)] {
        let a = spawn_args(&e, &m, &["/bin/cp", "/x", to], json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]), files);
        assert_eq!(e.code("spawn", a), "InAttached", "{to}");
    }
    let a = spawn_args(
        &e,
        &m,
        &["/bin/cp", "-R", "/files/attached", "/files/copy"],
        json!([{ "arg": 2, "walk": true }, { "arg": 3, "role": "write", "walk": true }]),
        true,
    );
    assert!(e.h.raw("spawn", a).is_ok(), "reading attached/ itself, recursively, is allowed");
    let out = e.proj.join("out.txt").to_string_lossy().into_owned();
    let a = spawn_args(
        &e,
        &m,
        &["/bin/cp", "/files/attached/in.txt", &out],
        json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]),
        true,
    );
    assert!(e.h.raw("spawn", a).is_ok(), "a copy OUT of attached/ is allowed");
    let a = spawn_args(
        &e,
        &m,
        &["/bin/mv", "/files/attached/in.txt", &out],
        json!([{ "arg": 1, "role": "write" }, { "arg": 2, "role": "write" }]),
        true,
    );
    assert_eq!(e.code("spawn", a), "InAttached", "mv's source is written: it is removed");
    let a = spawn_args(&e, &m, &["/bin/rm", "/files/attached"], json!([{ "arg": 1, "role": "write" }]), true);
    assert_eq!(e.code("spawn", a), "InAttached", "attached/ itself");
    if e.proj.join("window-ml-files/s1/Attached").exists() {
        let a = spawn_args(
            &e,
            &m,
            &["/bin/cp", "/x", "/files/Attached/n"],
            json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]),
            true,
        );
        assert_eq!(
            e.code("spawn", a),
            "InAttached",
            "a case-insensitive filesystem reaches attached/ by another spelling"
        );
    }
    e.h.close();
}

#[test]
fn a_role_that_is_neither_read_nor_write_is_a_bad_request_and_an_absent_one_reads() {
    let (mut e, m) = uploads_env();
    for r in [json!("w"), json!(true), json!(null)] {
        let a = spawn_args(&e, &m, &["/bin/rm", "/files/out.txt"], json!([{ "arg": 1, "role": r }]), true);
        assert_eq!(e.code("spawn", a), "BadRequest", "{r}");
    }
    let a = spawn_args(&e, &m, &["/bin/rm", "/files/attached/in.txt"], json!([{ "arg": 1 }]), true);
    assert!(e.h.raw("spawn", a).is_ok(), "an older worker sends no role: read, as before");
    e.h.close();
}

#[test]
fn files_names_only_this_sessions_uploads_mount_and_one_still_held() {
    let (mut e, m) = uploads_env();
    let mut a = spawn_args(&e, &m, &["/bin/cat", "/files/out.txt"], json!([{ "arg": 1 }]), true);
    a["files"]["session"] = json!("s2");
    assert_eq!(e.code("spawn", a), "UnknownMount", "another session's mount");
    let other = e.root.join("plain");
    std::fs::create_dir(&other).unwrap();
    let plain = e.mount_at("s2", &other, "rw", None);
    let mut a = spawn_args(&e, &plain, &["/bin/cat", "/files/out.txt"], json!([{ "arg": 1 }]), true);
    a["files"]["session"] = json!("s2");
    assert_eq!(e.code("spawn", a), "BadRequest", "a mount with no uploads folder has no /files");
    let folder = e.proj.join("window-ml-files/s1");
    std::fs::rename(&folder, e.proj.join("moved")).unwrap();
    std::fs::create_dir_all(folder.join("attached")).unwrap();
    let a = spawn_args(&e, &m, &["/bin/cat", "/files/out.txt"], json!([{ "arg": 1 }]), true);
    assert_eq!(e.code("spawn", a), "MountReplaced", "the uploads folder was replaced");
    e.h.close();
}

#[test]
fn a_recursive_write_on_a_folder_that_holds_attached_is_refused() {
    let (mut e, m) = uploads_env();
    let retry = "/files holds attached/, which a recursive write there could change: name the file instead, as in /files/notes.txt rather than /files/";
    let a =
        spawn_args(&e, &m, &["/bin/rm", "-r", "/files"], json!([{ "arg": 2, "role": "write", "walk": true }]), true);
    let r = e.h.raw("spawn", a).unwrap_err();
    assert_eq!(code_of(&r), "InAttached", "rm -r of the uploads folder removes attached/ with it");
    assert_eq!(
        r["message"],
        json!(retry),
        "the retry names paths only: a program's own shape would teach rm to delete the cwd's notes.txt"
    );
    let a = spawn_args(
        &e,
        &m,
        &["/bin/mv", "notes.txt", "/files/"],
        json!([{ "arg": 1, "role": "write", "walk": true }, { "arg": 2, "role": "write", "walk": true }]),
        true,
    );
    let r = e.h.raw("spawn", a).unwrap_err();
    assert_eq!(code_of(&r), "InAttached");
    assert_eq!(
        r["message"],
        json!(
            "/files/ holds attached/, which a recursive write there could change: name the file instead, as in /files/notes.txt rather than /files/"
        ),
        "the path as the call wrote it, and the same program-neutral retry"
    );
    let proj = e.proj.to_string_lossy().into_owned();
    let a = spawn_args(&e, &m, &["/bin/rm", "-r", &proj], json!([{ "arg": 2, "role": "write", "walk": true }]), false);
    assert_eq!(e.code("spawn", a), "InAttached", "by any name, and from further up");
    let a = spawn_args(
        &e,
        &m,
        &["/bin/cp", "-R", "/x/attached", "/files/"],
        json!([{ "arg": 2, "walk": true }, { "arg": 3, "role": "write", "walk": true }]),
        true,
    );
    assert_eq!(e.code("spawn", a), "InAttached", "cp -R of a folder named attached merges into attached/");
    let a =
        spawn_args(&e, &m, &["/bin/cp", "/x", "/files/"], json!([{ "arg": 1 }, { "arg": 2, "role": "write" }]), true);
    assert!(e.h.raw("spawn", a).is_ok(), "a plain copy into the folder creates one name beside attached/");
    let a = spawn_args(
        &e,
        &m,
        &["/bin/rm", "-r", "/files/sub"],
        json!([{ "arg": 2, "role": "write", "walk": true }]),
        true,
    );
    assert!(e.h.raw("spawn", a).is_ok(), "a folder beside attached/ holds nothing of it");
    e.h.close();
}

// --- the splice: a redacted value written back to its own file (window-ml SECRET_HANDLES.md, ruling 100) ---

/// The value P holds, which no answer or refusal may quote.
const SECRET: &str = "s3cr3t-value-0123456789";

/// A project file `p.env` holding [`SECRET`] on its first line, mounted; the mount id and P's basis.
fn splice_env() -> (Env, String, Value) {
    let mut e = Env::new();
    std::fs::write(e.proj.join("p.env"), format!("KEY={SECRET}\nother=1\n")).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "p.env");
    (e, m, b)
}

/// The one part that puts P's value (bytes 4.. of P) in place of `drop` bytes at 4 of the sent content.
fn value_part(drop: usize) -> Value {
    json!([{ "at": 4, "drop": drop, "from": 4, "take": SECRET.len() }])
}

fn sha_hex(b: &[u8]) -> String {
    use sha2::Digest;
    hex_of(&sha2::Sha256::digest(b))
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A refusal that leaves P as it was, no temp file behind, and P's value in none of its text.
fn assert_refused_untouched(e: &Env, r: &Refused, code: &str, before: &[u8]) {
    assert_eq!(code_of(r), code, "{r}");
    assert!(!r.to_string().contains(SECRET), "a refusal quotes P: {r}");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), before);
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
}

#[test]
fn hello_offers_the_splice_with_its_cap() {
    let e = Env::new();
    let mut h = e.h;
    assert_eq!(h.ok("hello", json!({}))["splice"], json!({ "max": 1 << 20 }));
    h.close();
}

#[test]
fn a_fake_of_the_values_length_is_replaced_by_ps_own_bytes() {
    let (mut e, m, b) = splice_env();
    let fake = "RDCTabcdefghijklmnopqrs";
    assert_eq!(fake.len(), SECRET.len());
    let sent = format!("KEY={fake}\nother=2\n");
    let id = e.begin(&m, "p.env", &b, sent.as_bytes()).unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(fake.len()) } })).unwrap();
    let landed = format!("KEY={SECRET}\nother=2\n");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), landed.as_bytes());
    assert_eq!((r["size"].clone(), r["sha256"].clone()), (json!(landed.len()), json!(sha_hex(landed.as_bytes()))));
    assert!(!r.to_string().contains(SECRET), "the answer carries P's bytes: {r}");
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_marker_changes_the_length_and_the_answer_describes_the_bytes_that_landed() {
    let (mut e, m, b) = splice_env();
    let marker = "[REDACTED:KEY]";
    let sent = format!("KEY={marker}\nother=2\n");
    let id = e.begin(&m, "p.env", &b, sent.as_bytes()).unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(marker.len()) } })).unwrap();
    let landed = format!("KEY={SECRET}\nother=2\n");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), landed.as_bytes());
    assert_eq!(r["size"], json!(landed.len()), "{r}");
    assert_eq!(r["sha256"], json!(sha_hex(landed.as_bytes())), "{r}");
    assert!(!r.to_string().contains(SECRET), "the answer carries P's bytes: {r}");
    e.h.close();
}

#[test]
fn several_parts_take_from_anywhere_in_p_and_keep_the_file_mode() {
    let (mut e, m, _) = splice_env();
    std::fs::set_permissions(e.proj.join("p.env"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let b = e.basis(&m, "p.env");
    // Two markers of the one value, and a part that restores "other" from P's second line.
    let sent = b"A=[R]\nB=[R]\nC=xxxxx\n";
    let parts = json!([
        { "at": 2, "drop": 3, "from": 4, "take": SECRET.len() },
        { "at": 8, "drop": 3, "from": 4, "take": SECRET.len() },
        { "at": 14, "drop": 5, "from": 5 + SECRET.len(), "take": 5 },
    ]);
    let id = e.begin(&m, "p.env", &b, sent).unwrap();
    e.h.ok("commit", json!({ "id": id, "splice": { "parts": parts } }));
    let landed = format!("A={SECRET}\nB={SECRET}\nC=other\n");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), landed.as_bytes());
    assert_eq!(std::fs::metadata(e.proj.join("p.env")).unwrap().permissions().mode() & 0o777, 0o600);
    e.h.close();
}

#[test]
fn an_empty_parts_list_lands_the_sent_bytes_as_a_plain_commit_does() {
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"plain\n").unwrap();
    let r = e.h.ok("commit", json!({ "id": id, "splice": { "parts": [] } }));
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), b"plain\n");
    assert_eq!((r["size"].clone(), r["sha256"].clone()), (json!(6), json!(sha_hex(b"plain\n"))));
    e.h.close();
}

#[test]
fn p_edited_or_only_touched_after_the_store_is_changed_since_judged() {
    // Another content at the same size, and the same content with a new mtime: the basis compares both.
    for edit in ["other", "touch"] {
        let (mut e, m, b) = splice_env();
        let p = e.proj.join("p.env");
        let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
        let before = if edit == "other" {
            let t = format!("KEY={}\nother=1\n", "x".repeat(SECRET.len()));
            std::fs::write(&p, &t).unwrap();
            t.into_bytes()
        } else {
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5)).unwrap();
            std::fs::read(&p).unwrap()
        };
        let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
        assert_refused_untouched(&e, &r, "ChangedSinceJudged", &before);
        e.h.close();
    }
}

#[test]
fn p_renamed_over_or_swapped_for_a_symlink_after_the_store_gives_none_of_its_bytes() {
    for swap in ["rename", "symlink"] {
        let (mut e, m, b) = splice_env();
        let p = e.proj.join("p.env");
        let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
        // The same bytes under a new inode, or a symlink to a copy elsewhere: neither is the file judged.
        let elsewhere = e.root.join("elsewhere.env");
        std::fs::copy(&p, &elsewhere).unwrap();
        let before = std::fs::read(&p).unwrap();
        if swap == "rename" {
            let twin = e.proj.join("twin");
            std::fs::copy(&p, &twin).unwrap();
            std::fs::rename(&twin, &p).unwrap();
        } else {
            std::fs::remove_file(&p).unwrap();
            symlink(&elsewhere, &p).unwrap();
        }
        let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
        assert_eq!(code_of(&r), "ChangedSinceJudged", "{swap}: {r}");
        assert!(!r.to_string().contains(SECRET));
        assert_eq!(std::fs::read(&elsewhere).unwrap(), before, "{swap}: the symlink's target is untouched");
        assert_eq!(std::fs::read(&p).unwrap(), before, "{swap}");
        assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
        e.h.close();
    }
}

#[test]
fn p_hard_linked_after_the_store_is_refused() {
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    std::fs::hard_link(e.proj.join("p.env"), e.proj.join("alias.env")).unwrap();
    let before = std::fs::read(e.proj.join("p.env")).unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_refused_untouched(&e, &r, "HardLinked", &before);
    e.h.close();
}

#[test]
fn p_over_the_diff_cap_is_too_big_to_splice_and_a_plain_commit_still_lands() {
    let mut e = Env::new();
    let p = e.proj.join("p.env");
    let mut big = format!("KEY={SECRET}\n").into_bytes();
    big.resize((1 << 20) + 1, b'.');
    std::fs::write(&p, &big).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "p.env");
    assert!(b.get("sha256").is_none(), "{b}");
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_refused_untouched(&e, &r, "EFBIG", &big);
    let b = e.basis(&m, "p.env");
    e.put(&m, "p.env", &b, b"replaced\n").unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), b"replaced\n");
    e.h.close();
}

#[test]
fn a_splice_on_a_new_file_has_nothing_to_restore_from() {
    let mut e = Env::new();
    let m = e.mount("s1");
    let id = e.begin(&m, "new.env", &Value::Null, b"KEY=[REDACTED:KEY]\n").unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_eq!(code_of(&r), "BadRequest", "{r}");
    assert!(!e.proj.join("new.env").exists());
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_malformed_splice_is_a_bad_request_and_writes_nothing() {
    let sent = b"KEY=[REDACTED:KEY]\nother=2\n";
    let n = SECRET.len();
    // Sorted and empty, so only their number is wrong.
    let many: Vec<Value> = (0..4097).map(|_| json!({ "at": 0, "drop": 0, "from": 0, "take": 0 })).collect();
    let bad = [
        ("not an object", json!([])),
        ("no parts", json!({})),
        ("parts not a list", json!({ "parts": {} })),
        ("a negative field", json!({ "parts": [{ "at": -1, "drop": 1, "from": 0, "take": 1 }] })),
        ("a missing field", json!({ "parts": [{ "at": 0, "drop": 1, "from": 0 }] })),
        ("a string field", json!({ "parts": [{ "at": "4", "drop": 14, "from": 4, "take": n }] })),
        (
            "unsorted",
            json!({ "parts": [{ "at": 10, "drop": 1, "from": 0, "take": 1 }, { "at": 2, "drop": 1, "from": 0, "take": 1 }] }),
        ),
        (
            "overlapping",
            json!({ "parts": [{ "at": 2, "drop": 4, "from": 0, "take": 1 }, { "at": 4, "drop": 1, "from": 0, "take": 1 }] }),
        ),
        ("past the sent content", json!({ "parts": [{ "at": 20, "drop": 20, "from": 4, "take": n }] })),
        ("past P", json!({ "parts": [{ "at": 4, "drop": 14, "from": 4, "take": 4096 }] })),
        ("too many parts", json!({ "parts": many })),
    ];
    for (what, splice) in bad {
        let (mut e, m, b) = splice_env();
        let before = std::fs::read(e.proj.join("p.env")).unwrap();
        let id = e.begin(&m, "p.env", &b, sent).unwrap();
        let r = e.h.raw("commit", json!({ "id": id, "splice": splice })).unwrap_err();
        assert_eq!(code_of(&r), "BadRequest", "{what}: {r}");
        assert_refused_untouched(&e, &r, "BadRequest", &before);
        e.h.close();
    }
}

#[test]
fn a_splice_that_would_land_over_the_stores_cap_is_too_big() {
    let (mut e, m, b) = splice_env();
    let sent = b"KEY=[R]\n";
    let before = std::fs::read(e.proj.join("p.env")).unwrap();
    let f = e.h.ok(
        "store",
        json!({ "mount": m, "session": "s1", "path": "p.env", "size": sent.len(), "basis": b, "cap": sent.len() }),
    );
    let id = f["id"].as_str().unwrap().to_string();
    e.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(sent) }));
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(3) } })).unwrap_err();
    assert_refused_untouched(&e, &r, "EFBIG", &before);
    e.h.close();
}

#[test]
fn a_splice_on_a_puts_commit_is_a_bad_request() {
    let mut e = Env::new();
    let f = e.h.ok("put", json!({ "path": e.proj.join("new.txt"), "size": 3 }));
    let id = f["id"].as_str().unwrap().to_string();
    assert!(id.starts_with('p'), "{f}");
    e.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(b"abc") }));
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": [] } })).unwrap_err();
    assert_eq!(code_of(&r), "BadRequest", "{r}");
    assert!(!e.proj.join("new.txt").exists());
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

// --- red team (e4): what a hostile or racing client must NOT get from a splice -----------------------------------

/// A project with the file in a SUBdirectory, so its parent can be swapped without touching the mount root.
fn splice_sub_env() -> (Env, String, Value) {
    let mut e = Env::new();
    std::fs::create_dir(e.proj.join("sub")).unwrap();
    std::fs::write(e.proj.join("sub/p.env"), format!("KEY={SECRET}\nother=1\n")).unwrap();
    let m = e.mount("s1");
    let b = e.basis(&m, "sub/p.env");
    (e, m, b)
}

#[test]
fn two_stores_on_one_p_commit_in_either_order_and_the_second_is_changed_since_judged() {
    // Both were judged against the same P, so whichever lands first changes what the other judged.
    for first in ["a", "b"] {
        let (mut e, m, b) = splice_env();
        let sent = b"KEY=[REDACTED:KEY]\n";
        let a = e.begin(&m, "p.env", &b, sent).unwrap();
        let c = e.begin(&m, "p.env", &b, sent).unwrap();
        let (one, two) = if first == "a" { (a, c) } else { (c, a) };
        e.h.ok("commit", json!({ "id": one, "splice": { "parts": value_part(14) } }));
        let before = std::fs::read(e.proj.join("p.env")).unwrap();
        let r = e.h.raw("commit", json!({ "id": two, "splice": { "parts": value_part(14) } })).unwrap_err();
        assert_refused_untouched(&e, &r, "ChangedSinceJudged", &before);
        e.h.close();
    }
}

#[test]
fn p_parent_swapped_after_the_store_takes_none_of_the_new_files_bytes() {
    let (mut e, m, b) = splice_sub_env();
    let id = e.begin(&m, "sub/p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    // The held parent is what was judged: move it aside and put a same-shaped decoy where the path now points.
    let old = e.proj.join("sub-old");
    std::fs::rename(e.proj.join("sub"), &old).unwrap();
    std::fs::create_dir(e.proj.join("sub")).unwrap();
    let decoy = format!("KEY={}\n", "x".repeat(SECRET.len()));
    std::fs::write(e.proj.join("sub/p.env"), &decoy).unwrap();
    let r = e.h.ok("commit", json!({ "id": id, "splice": { "parts": value_part(14) } }));
    let landed = format!("KEY={SECRET}\n");
    assert_eq!(std::fs::read(old.join("p.env")).unwrap(), landed.as_bytes(), "{r}");
    assert_eq!(std::fs::read(e.proj.join("sub/p.env")).unwrap(), decoy.as_bytes(), "{r}");
    assert!(!r.to_string().contains(SECRET), "{r}");
    e.h.close();
}

#[test]
fn p_removed_after_the_store_is_changed_since_judged_and_nothing_is_created() {
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    std::fs::remove_file(e.proj.join("p.env")).unwrap();
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged", "{r}");
    assert!(!r.to_string().contains(SECRET), "{r}");
    assert!(!e.proj.join("p.env").exists(), "a splice is not a create");
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn p_replaced_by_a_directory_or_a_fifo_is_refused_without_blocking() {
    for kind in ["dir", "fifo"] {
        let (mut e, m, b) = splice_env();
        let p = e.proj.join("p.env");
        let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
        std::fs::remove_file(&p).unwrap();
        if kind == "dir" {
            std::fs::create_dir(&p).unwrap();
        } else {
            let ok = std::process::Command::new("mkfifo").arg(&p).status().map(|s| s.success()).unwrap_or(false);
            if !ok {
                e.h.close();
                continue;
            }
        }
        let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
        assert_eq!(code_of(&r), "ChangedSinceJudged", "{kind}: {r}");
        assert!(!r.to_string().contains(SECRET), "{kind}: {r}");
        assert!(std::fs::symlink_metadata(&p).is_ok(), "{kind}: P is left as it was");
        assert!(leftovers(&e.proj).is_empty(), "{kind}: {:?}", leftovers(&e.proj));
        e.h.close();
    }
}

#[test]
fn a_part_with_an_extreme_offset_is_a_bad_request_and_never_panics() {
    let n = SECRET.len();
    let bad = [
        ("at", json!({ "parts": [{ "at": u64::MAX, "drop": 0, "from": 4, "take": 1 }] })),
        ("drop", json!({ "parts": [{ "at": 0, "drop": u64::MAX, "from": 4, "take": 1 }] })),
        ("from", json!({ "parts": [{ "at": 4, "drop": 14, "from": u64::MAX, "take": 1 }] })),
        ("take", json!({ "parts": [{ "at": 4, "drop": 14, "from": 4, "take": u64::MAX }] })),
        ("from and take", json!({ "parts": [{ "at": 4, "drop": 14, "from": u64::MAX - 1, "take": 2 }] })),
        (
            "a second part inside the first",
            json!({ "parts": [{ "at": 4, "drop": 14, "from": 4, "take": n }, { "at": 4, "drop": 0, "from": 0, "take": 0 }] }),
        ),
    ];
    for (_what, splice) in bad {
        let (mut e, m, b) = splice_env();
        let before = std::fs::read(e.proj.join("p.env")).unwrap();
        let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
        let r = e.h.raw("commit", json!({ "id": id, "splice": splice })).unwrap_err();
        assert_refused_untouched(&e, &r, "BadRequest", &before);
        e.h.close();
    }
}

#[test]
fn a_splice_short_of_the_sent_bytes_is_refused_and_the_store_still_commits() {
    let (mut e, m, b) = splice_env();
    let before = std::fs::read(e.proj.join("p.env")).unwrap();
    let sent = b"KEY=[REDACTED:KEY]\n";
    let f = e.h.ok("store", json!({ "mount": m, "session": "s1", "path": "p.env", "size": sent.len(), "basis": b }));
    let id = f["id"].as_str().unwrap().to_string();
    e.h.ok("write", json!({ "id": id, "offset": 0, "bytes": b64(&sent[..5]) }));
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": value_part(14) } })).unwrap_err();
    assert_eq!(code_of(&r), "BadRequest", "{r}");
    assert!(!r.to_string().contains(SECRET), "{r}");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), before, "a refused commit does not touch P");
    // The refusal is about the byte count, not the store: the rest arrives and the splice lands P's own bytes.
    e.h.ok("write", json!({ "id": id, "offset": 5, "bytes": b64(&sent[5..]) }));
    e.h.ok("commit", json!({ "id": id, "splice": { "parts": value_part(14) } }));
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), format!("KEY={SECRET}\n").as_bytes());
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_store_judged_against_another_files_basis_is_refused_and_stages_nothing() {
    let (mut e, m, _) = splice_env();
    std::fs::copy(e.proj.join("p.env"), e.proj.join("q.env")).unwrap();
    let q = e.basis(&m, "q.env");
    let before = std::fs::read(e.proj.join("p.env")).unwrap();
    // q holds the same bytes and is a different file. A basis names one file: a store against a sibling's stat must
    // never be accepted, or the splice would restore whatever that sibling held.
    let r =
        e.h.raw("store", json!({ "mount": m, "session": "s1", "path": "p.env", "size": 19, "basis": q })).unwrap_err();
    assert_eq!(code_of(&r), "ChangedSinceJudged", "{r}");
    assert!(!r.to_string().contains(SECRET), "{r}");
    assert_eq!(std::fs::read(e.proj.join("p.env")).unwrap(), before);
    assert!(leftovers(&e.proj).is_empty(), "{:?}", leftovers(&e.proj));
    e.h.close();
}

#[test]
fn a_splice_answer_carries_offsets_outcomes_and_a_hash_never_p_bytes() {
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    let r = e.h.ok("commit", json!({ "id": id, "splice": { "parts": value_part(14) } }));
    let keys: Vec<&String> = r.as_object().unwrap().keys().collect();
    let mut want = vec!["id", "mount", "path", "sha256", "size"];
    let mut got: Vec<&String> = keys;
    want.sort();
    got.sort();
    assert_eq!(got, want, "{r}");
    assert!(!r.to_string().contains(SECRET), "the answer carries P's bytes: {r}");
    e.h.close();
}

#[test]
fn a_part_carrying_a_bytes_field_never_uses_it() {
    // The wire's part is offsets only. Whatever the parser does with an extra field, its bytes must not land: the
    // offsets alone decide the content.
    let (mut e, m, b) = splice_env();
    let id = e.begin(&m, "p.env", &b, b"KEY=[REDACTED:KEY]\n").unwrap();
    let mut part = value_part(14);
    part[0]["bytes"] = b64(b"AAAAAAAAAAAAAAAAAAAAAA");
    let r = e.h.raw("commit", json!({ "id": id, "splice": { "parts": part } }));
    let landed = std::fs::read(e.proj.join("p.env")).unwrap();
    match r {
        Ok(v) => assert_eq!(landed, format!("KEY={SECRET}\n").as_bytes(), "the offsets decide the bytes: {v}"),
        Err(e) => {
            assert_eq!(code_of(&e), "BadRequest", "{e}");
            assert_eq!(landed, format!("KEY={SECRET}\nother=1\n").as_bytes(), "a refusal leaves P as it was");
        }
    }
    e.h.close();
}
