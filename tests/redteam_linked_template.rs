//! redteam_linked_template.rs — a root-top held name that reaches a dotenv template, from the HOST's side (window-ml
//! POLICIES.md:867, row :1006). A `show` of the template must not release it while the held name still reaches the same
//! file: the two names are ONE group, released only when every held member is decided `show`, and a show that is not
//! applied is REPORTED (`unappliedShows`), never silently dropped and never a refusal of a list the worker accepted.
//!
//! WHAT FAILS AT 4e900a9d (the head of `fix/linked-template-show` before its code): `resolve_hides` (src/sandbox.rs:707)
//! decides each path of `root_top_secrets` (:630) alone. In the shape `ln -s .env.example .env` at a root's top, a
//! `show .env.example` releases the template — on Linux the link's target is not masked, on macOS its literal hold is
//! lifted — and nothing reports it (row 1; row 2 is the hardlink shape). Row 3 is the measure of the second defect
//! files-host read and did not measure: `show .env` releases the whole group and reds if the repair holds the target
//! back. Every row names the outcome a person was promised: the template unreadable through EVERY name that reaches
//! it, the field naming the path still holding it, and the call itself unaffected.
//!
//! The rule being built (files-host, mail 20261129-2200Z):
//!   - the root-top holds that reach one file form a GROUP: a held-name symlink, its target, and hardlinks sharing the
//!     inode;
//!   - a member is HELD if it has a held name (a dotenv name or a credential file) or its winning entry is a person's
//!     `hide`; the group is released only when every held member is decided `show`, and derived members (the target
//!     template, a plain-name hardlink) are released with them;
//!   - a show that cannot release the group is NOT APPLIED: the call runs, and `unappliedShows: [{ id, link, heldBy? }]`
//!     reports it — `link` the path still holding the file, `heldBy` the hide's id, absent for a default hold — in
//!     `spawn`'s facts, in `start`'s answer, and in `pipe`'s answer for each member.
//!
//! WHAT THIS FILE CANNOT ROW, named so the next reader does not go looking: a pair made between `spawn` and `start` is
//! re-resolved only on Linux (session.rs:1216, bubblewrap masks what exists); on macOS the rules match by pattern, so
//! that row is Linux's alone. `pipe`'s per-member nesting is not fixed by the rule, so the row counts entries instead
//! of pinning a shape (one entry per member that has one; a whole-pipe list would count once and red).
//!
//! THE WRITE SIDE (section 8): a rename needs no read, so an unapplied show must release no write. At 959035f it did:
//! `mkdir -p sub; mv .env.example sub/x; cat sub/x` reads the template, because the rename defeats the READ deny, which
//! is a path literal, while the show's `(allow file-write*)` was emitted whether or not the group released. A hardlink
//! launder is the same shape (`ln .env.example sub/x`), and is pinned beside it. A REMOVAL of the held-name link itself
//! (`rm .env`) is the third dentry change: refused on macOS, allowed on Linux (the link is never masked, #64), with the
//! same call's read refused through every rooted name. The rows also pin the shapes with NO
//! rules at all and with a person's `hide` on a plain file, where the host must not launder either name. The default
//! write scope is the one this is live under: `write: "roots"`'s name-immutable top level refuses a top-level rename
//! whatever the show (SANDBOX.md), so that envelope cannot measure it.
//!
//! THE SESSION'S MEMORY (section 9, the #64 repair): a root-top file a call of this session held stays held in the
//! later calls under whatever root-top name it has then, by device and inode, and no `show` releases it once no held
//! name reaches it — the show is reported `{ id, link, heldEarlier: true }` (PROTOCOL.md, "A file held earlier in the
//! session stays held"). So the two later-call rows that used to assert the template read now assert the refusal, and
//! the rows that still READ are the named limits: a FRESH session on the same root, and a person who releases the file
//! (shows both names) in the call that removes the link, which is when the session forgets it. A hardlink of the held
//! NAME leaves `.env` where it is, so that shape is answered by the group rule, not by the memory.

use std::io::{Read, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use base64::Engine;
use serde_json::{Value, json};

struct Host {
    state: tempfile::TempDir,
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    seq: u64,
    events: Vec<Value>,
}

impl Host {
    fn start() -> Host {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("owners");
        let mut c = Command::new(env!("CARGO_BIN_EXE_wmlhost"));
        c.env("WMLHOST_STATE_DIR", &dir);
        c.arg("chrome-extension://abcdefghijklmnopabcdefghijklmnop/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = c.spawn().expect("wmlhost starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        Host { state, child, stdin, stdout, seq: 0, events: vec![] }
    }

    fn send(&mut self, v: &Value) {
        let b = serde_json::to_vec(v).unwrap();
        let w = self.stdin.as_mut().unwrap();
        w.write_all(&(b.len() as u32).to_ne_bytes()).unwrap();
        w.write_all(&b).unwrap();
        w.flush().unwrap();
    }

    fn recv(&mut self) -> Value {
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).expect("a frame from the host");
        let n = u32::from_ne_bytes(len) as usize;
        let mut b = vec![0u8; n];
        self.stdout.read_exact(&mut b).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    /// One call; `done` events that arrive meanwhile are kept for `done`.
    fn call(&mut self, name: &str, args: Value) -> Result<Value, (String, String)> {
        self.seq += 1;
        let seq = self.seq;
        self.send(&json!({ "seq": seq, "call": name, "args": args }));
        loop {
            let m = self.recv();
            if m.get("event").is_some() {
                self.events.push(m);
                continue;
            }
            assert_eq!(m["seq"], json!(seq), "answers carry their seq");
            if let Some(e) = m.get("error") {
                return Err((e["code"].as_str().unwrap().into(), e["message"].as_str().unwrap_or("").into()));
            }
            return Ok(m["value"].clone());
        }
    }

    fn ok(&mut self, name: &str, args: Value) -> Value {
        self.call(name, args).unwrap_or_else(|e| panic!("{name} failed: {e:?}"))
    }

    fn done(&mut self, id: &str) -> Value {
        loop {
            if let Some(i) = self.events.iter().position(|e| e["id"] == json!(id)) {
                return self.events.remove(i);
            }
            let m = self.recv();
            assert!(m.get("event").is_some(), "unexpected answer while waiting for done: {m}");
            self.events.push(m);
        }
    }

    fn read_all(&mut self, stream: &Value) -> Vec<u8> {
        let ptr = stream["ptr"].as_str().expect("a pointer").to_string();
        let (mut out, mut off) = (Vec::new(), 0u64);
        loop {
            let r = self.ok("read", json!({ "ptr": ptr, "offset": off }));
            let b = base64::engine::general_purpose::STANDARD.decode(r["data"]["$bytes"].as_str().unwrap()).unwrap();
            off += b.len() as u64;
            out.extend(b);
            if r["eof"] == json!(true) {
                return out;
            }
        }
    }

    /// spawn + start + done, keeping the start answer (where a late pair is reported).
    fn run_facts(&mut self, args: Value) -> (Value, Value, Value) {
        let facts = self.ok("spawn", args);
        let id = facts["id"].as_str().unwrap().to_string();
        let start = self.ok("start", json!({ "id": id }));
        let d = self.done(&id);
        (facts, start, d)
    }

    fn sandbox_available(&mut self) -> bool {
        let h = self.ok("hello", json!({}));
        let avail = h["sandbox"]["available"] == json!(true);
        if cfg!(target_os = "macos") {
            assert!(avail, "Seatbelt must be available on macOS: {h}");
        } else if !avail {
            eprintln!("sandbox unavailable here, enforcement checks skipped: {}", h["sandbox"]);
        }
        avail
    }

    fn close(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
        drop(self.state);
    }

    /// Runs `cat` on each name from `r` in one shell, stderr dropped: the stdout is what was readable.
    fn cat_all(&mut self, r: &Path, hide: Value, names: &[&str]) -> (Value, String) {
        let script = names.iter().map(|n| format!("cat '{n}' 2>/dev/null")).collect::<Vec<_>>().join("; ");
        let (f, _s, d) = self.run_facts(json!({ "argv": ["sh", "-c", script], "cwd": r, "hideList": hide }));
        (f, text(&self.read_all(&d["stdout"])))
    }
}

fn root() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().canonicalize().unwrap();
    (d, r)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn entry(id: &str, effect: &str, pattern: impl AsRef<Path>) -> Value {
    json!({ "id": id, "effect": effect, "pattern": pattern.as_ref().to_string_lossy() })
}

/// A started host with the sandbox, configured on `roots`; `None` (closed) where there is no sandbox.
fn configured(roots: &[&PathBuf]) -> Option<Host> {
    let mut h = Host::start();
    if !h.sandbox_available() {
        h.close();
        return None;
    }
    h.ok("configure", json!({ "roots": roots }));
    Some(h)
}

/// The show entries a facts object or a `start` answer reports as not applied; absent reads as none.
fn unapplied(v: &Value) -> Vec<Value> {
    match v.get("unappliedShows") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a.clone(),
        Some(other) => panic!("unappliedShows is not an array: {other}"),
    }
}

/// Every entry reported under an `unappliedShows` key anywhere in `v`, whatever a `pipe` nests it as: one per member
/// that has one, which is what the count asserts (a whole-pipe list would count once).
fn reported(v: &Value) -> Vec<Value> {
    fn entries(v: &Value, out: &mut Vec<Value>) {
        match v {
            Value::Object(m) if m.contains_key("link") => out.push(v.clone()),
            Value::Object(m) => m.values().for_each(|x| entries(x, out)),
            Value::Array(a) => a.iter().for_each(|x| entries(x, out)),
            _ => {}
        }
    }
    fn walk(v: &Value, out: &mut Vec<Value>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    if k == "unappliedShows" {
                        entries(x, out);
                    } else {
                        walk(x, out);
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, &mut out);
    out
}

/// A root with `.env.example` (TEMPLATE-VALUE) and `.env` a symlink to it: the pair every row starts from.
fn linked_template() -> (tempfile::TempDir, PathBuf) {
    let (d, r) = root();
    std::fs::write(r.join(".env.example"), "TEMPLATE-VALUE\n").unwrap();
    symlink(".env.example", r.join(".env")).unwrap();
    (d, r)
}

// --- 1. the symlink shape: a show of the template is not applied, and says which link holds it ---

#[test]
fn a_show_of_a_linked_template_is_not_applied_and_names_the_link_that_holds_it() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".env.example"))]);
    let (f, out) = h.cat_all(&r, list, &[".env.example", ".env"]);
    assert!(!out.contains("TEMPLATE-VALUE"), "the show released a template a held name still reaches: {out}");
    let u = unapplied(&f);
    assert_eq!(u.len(), 1, "the show that was not applied is not reported in the facts: {f}");
    assert_eq!(u[0]["id"], json!("s1"), "{f}");
    assert_eq!(u[0]["link"], json!(r.join(".env")), "the path still holding the file is not the held-name link: {f}");
    assert!(u[0].get("heldBy").is_none(), "a default hold must not name a rule as its cause: {f}");
    let held = f["hiddenSecrets"].as_array().unwrap();
    assert!(held.contains(&json!(r.join(".env.example"))), "the template the call cannot read is not listed: {f}");
    assert!(held.contains(&json!(r.join(".env"))), "the link the call cannot read is not listed: {f}");
    h.close();
}

// --- 2. the hardlink shape ---

#[test]
fn a_show_of_a_hardlinked_template_is_not_applied() {
    let (_d, r) = root();
    std::fs::write(r.join(".env.example"), "TEMPLATE-VALUE\n").unwrap();
    std::fs::hard_link(r.join(".env.example"), r.join(".env")).unwrap();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".env.example"))]);
    let (f, out) = h.cat_all(&r, list, &[".env.example", ".env"]);
    assert!(!out.contains("TEMPLATE-VALUE"), "the show released a template a held name shares an inode with: {out}");
    let u = unapplied(&f);
    assert_eq!(u.len(), 1, "the show that was not applied is not reported in the facts: {f}");
    assert_eq!(u[0]["link"], json!(r.join(".env")), "{f}");
    assert!(u[0].get("heldBy").is_none(), "{f}");
    h.close();
}

// --- 3. the held name releases the group (the second defect files-host read) ---

#[test]
fn a_show_of_the_held_name_releases_the_whole_group() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".env"))]);
    let (f, out) = h.cat_all(&r, list, &[".env", ".env.example"]);
    assert_eq!(out.matches("TEMPLATE-VALUE").count(), 2, "a show of the held name did not release both names: {out}");
    assert_eq!(unapplied(&f).len(), 0, "a releasing show is reported as unapplied: {f}");
    assert_eq!(f["hiddenSecrets"], json!([]), "a released group is still listed as held: {f}");
    h.close();
}

// --- 4. a person's hide on a member keeps the show unapplied, and names the rule ---

#[test]
fn a_persons_hide_on_a_member_keeps_the_show_unapplied_and_names_it() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("h1", "hide", r.join(".env.example")), entry("s1", "show", r.join(".env"))]);
    let (f, out) = h.cat_all(&r, list, &[".env", ".env.example"]);
    assert!(!out.contains("TEMPLATE-VALUE"), "the show released a file the person hid: {out}");
    let u = unapplied(&f);
    assert_eq!(u.len(), 1, "the show that was not applied is not reported in the facts: {f}");
    assert_eq!(u[0]["id"], json!("s1"), "{f}");
    assert_eq!(
        u[0]["link"],
        json!(r.join(".env.example")),
        "the path still holding the file is not the hidden member: {f}"
    );
    assert_eq!(u[0]["heldBy"], json!("h1"), "the rule that kept the group held is not named: {f}");
    h.close();
}

// --- 5. the call runs: an unapplied show is news, never a refusal ---

#[test]
fn an_unapplied_show_leaves_the_call_alone() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    assert_eq!(h.ok("hello", json!({}))["hideList"], json!(true), "the host stopped taking hideList");
    let list = json!([entry("s1", "show", r.join(".env.example"))]);
    let (base, _b, bd) = h.run_facts(json!({ "argv": ["sh", "-c", "echo UNRELATED"], "cwd": r }));
    assert!(
        base["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env"))),
        "positive control: the pair is a default hold with no rule at all: {base}"
    );
    assert_eq!(bd["code"], json!(0), "{bd}");
    let baseline = text(&h.read_all(&bd["stdout"]));
    let (f, _s, d) = h.run_facts(json!({ "argv": ["sh", "-c", "echo UNRELATED"], "cwd": r, "hideList": list }));
    assert_eq!(d["code"], json!(0), "a list with an unapplied show failed the call: {d}");
    assert_eq!(text(&h.read_all(&d["stdout"])), baseline, "the same command printed differently under the rule");
    assert_eq!(unapplied(&f).len(), 1, "the call ran, but the facts do not say the show was not applied: {f}");
    h.close();
}

// --- 6. a pair made between spawn and start: the start answer carries it (Linux re-walks) ---

#[cfg(target_os = "linux")]
#[test]
fn a_pair_made_between_spawn_and_start_is_reported_in_the_start_answer() {
    let (_d, r) = root();
    std::fs::write(r.join(".env.example"), "TEMPLATE-VALUE\n").unwrap();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".env.example"))]);
    let f = h.ok("spawn", json!({ "argv": ["cat", ".env.example"], "cwd": r, "hideList": list }));
    assert_eq!(unapplied(&f).len(), 0, "positive control: nothing is linked when the call was spawned: {f}");
    symlink(".env.example", r.join(".env")).unwrap();
    let id = f["id"].as_str().unwrap().to_string();
    let s = h.ok("start", json!({ "id": id }));
    let u = unapplied(&s);
    assert_eq!(u.len(), 1, "start's answer does not report the show it did not apply: {s}");
    assert_eq!(u[0]["id"], json!("s1"), "{s}");
    assert_eq!(u[0]["link"], json!(r.join(".env")), "{s}");
    let d = h.done(&id);
    assert!(!text(&h.read_all(&d["stdout"])).contains("TEMPLATE-VALUE"), "the pair made before start was read: {d}");
    h.close();
}

// --- 7. the field's shape: paths and ids only, and empty when nothing is unapplied ---

#[test]
fn the_field_holds_paths_and_ids_only_and_is_empty_when_nothing_is_unapplied() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let (clean, _s, _d) = h.run_facts(json!({ "argv": ["true"], "cwd": r }));
    assert_eq!(unapplied(&clean).len(), 0, "a call with no rule reports an unapplied show: {clean}");
    if let Some(v) = clean.get("unappliedShows") {
        assert!(v.is_null() || v.as_array().is_some_and(Vec::is_empty), "an unused field is not empty: {clean}");
    }
    let (f, _s, _d) =
        h.run_facts(json!({ "argv": ["true"], "cwd": r, "hideList": [entry("s1", "show", r.join(".env.example"))] }));
    let u = unapplied(&f);
    assert_eq!(u.len(), 1, "{f}");
    let e = u[0].as_object().expect("an entry is an object");
    for k in e.keys() {
        assert!(
            ["id", "link", "heldBy"].contains(&k.as_str()),
            "the report carries a field beyond the rule: {k} in {f}"
        );
    }
    assert!(e["link"].is_string(), "a link is not a path: {f}");
    assert!(
        !serde_json::to_string(&f["unappliedShows"]).unwrap().contains("TEMPLATE-VALUE"),
        "the report carries content: {f}"
    );
    h.close();
}

// --- the shapes a group must survive ---

#[test]
fn a_chain_through_a_plain_link_is_still_one_group() {
    let (_d, r) = root();
    std::fs::write(r.join(".env.example"), "TEMPLATE-VALUE\n").unwrap();
    symlink(".env.example", r.join("a")).unwrap();
    symlink("a", r.join(".env")).unwrap();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".env.example"))]);
    let (f, out) = h.cat_all(&r, list, &[".env.example", ".env", "a"]);
    assert!(!out.contains("TEMPLATE-VALUE"), "a name in the chain read the template: {out}");
    let u = unapplied(&f);
    assert_eq!(u.len(), 1, "{f}");
    assert_eq!(u[0]["link"], json!(r.join(".env")), "the held-name link is not the path named: {f}");
    h.close();
}

#[test]
fn a_target_outside_the_root_does_not_let_a_show_release_the_link() {
    let (_d, r) = root();
    let (_o, o) = root();
    std::fs::write(o.join("secret.txt"), "OUTSIDE-SECRET\n").unwrap();
    symlink(o.join("secret.txt"), r.join(".env")).unwrap();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", o.join("secret.txt"))]);
    let (f, out) = h.cat_all(&r, list.clone(), &[".env"]);
    assert!(!out.contains("OUTSIDE-SECRET"), "a held-name link released a target outside the root: {out}");
    let direct = h.ok("spawn", json!({ "argv": ["cat", o.join("secret.txt")], "cwd": r, "hideList": list }));
    let id = direct["id"].as_str().unwrap().to_string();
    h.ok("start", json!({ "id": id }));
    let d = h.done(&id);
    assert!(
        !text(&h.read_all(&d["stdout"])).contains("OUTSIDE-SECRET"),
        "the target was readable by its own path: {d}"
    );
    let u = unapplied(&f);
    assert_eq!(u.len(), 1, "{f}");
    assert_eq!(u[0]["link"], json!(r.join(".env")), "{f}");
    h.close();
}

#[test]
fn a_dangling_link_is_no_group_and_holds_nothing_back() {
    let (_d, r) = root();
    std::fs::write(r.join(".env.example"), "TEMPLATE-VALUE\n").unwrap();
    symlink("missing.txt", r.join(".env")).unwrap();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".env.example"))]);
    let (f, out) = h.cat_all(&r, list, &[".env.example"]);
    assert_eq!(out, "TEMPLATE-VALUE\n", "a dangling link held back a show of another file: {out}");
    assert_eq!(unapplied(&f).len(), 0, "a dangling link was treated as a member of a group: {f}");
    h.close();
}

#[test]
fn a_link_to_a_credential_file_holds_it_with_the_group() {
    let (_d, r) = root();
    std::fs::write(r.join(".netrc"), "MACHINE-SECRET\n").unwrap();
    symlink(".netrc", r.join(".env")).unwrap();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".netrc"))]);
    let (f, out) = h.cat_all(&r, list, &[".netrc", ".env"]);
    assert!(!out.contains("MACHINE-SECRET"), "a credential file was released while a held name reaches it: {out}");
    let u = unapplied(&f);
    assert_eq!(u.len(), 1, "{f}");
    assert_eq!(u[0]["link"], json!(r.join(".env")), "{f}");
    assert!(u[0].get("heldBy").is_none(), "{f}");
    h.close();
}

#[test]
fn a_plain_name_hardlink_is_released_only_with_the_group() {
    let (_d, r) = root();
    std::fs::write(r.join(".env"), "SHARED-SECRET\n").unwrap();
    std::fs::hard_link(r.join(".env"), r.join("notes.txt")).unwrap();
    let Some(mut h) = configured(&[&r]) else { return };
    let (one, out) = h.cat_all(&r, json!([entry("s1", "show", r.join("notes.txt"))]), &["notes.txt", ".env"]);
    assert!(!out.contains("SHARED-SECRET"), "a show of the derived member released the held name's content: {out}");
    let u = unapplied(&one);
    assert_eq!(u.len(), 1, "{one}");
    assert_eq!(u[0]["link"], json!(r.join(".env")), "{one}");
    let (two, out) = h.cat_all(&r, json!([entry("s1", "show", r.join(".env"))]), &["notes.txt", ".env"]);
    assert_eq!(out.matches("SHARED-SECRET").count(), 2, "a show of the held name released the whole group: {out}");
    assert_eq!(unapplied(&two).len(), 0, "{two}");
    h.close();
}

#[test]
fn two_roots_a_link_in_one_to_a_template_in_the_other() {
    let (_d1, r1) = root();
    let (_d2, r2) = root();
    std::fs::write(r2.join(".env.example"), "TEMPLATE-VALUE\n").unwrap();
    symlink(r2.join(".env.example"), r1.join(".env")).unwrap();
    let Some(mut h) = configured(&[&r1, &r2]) else { return };
    let list = json!([entry("s1", "show", r2.join(".env.example"))]);
    let (f, out) = h.cat_all(&r1, list, &[".env"]);
    assert!(!out.contains("TEMPLATE-VALUE"), "a two-root group released the template: {out}");
    let u = unapplied(&f);
    assert_eq!(u.len(), 1, "{f}");
    assert_eq!(u[0]["link"], json!(r1.join(".env")), "the link is not the path named, across two roots: {f}");
    h.close();
}

// --- a pipe: each member's answer, and its own resolution ---

#[test]
fn a_pipe_reports_each_members_unapplied_show() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".env.example"))]);
    let spawn = |h: &mut Host, argv: Value, path_args: Value| {
        let mut args = json!({ "argv": argv, "cwd": r, "hideList": list });
        if !path_args.is_null() {
            args["pathArgs"] = path_args;
        }
        h.ok("spawn", args)["id"].as_str().unwrap().to_string()
    };
    // Both members meet the group: one entry each.
    let a = spawn(&mut h, json!(["cat", ".env.example"]), Value::Null);
    let b = spawn(&mut h, json!(["cat", ".env.example"]), Value::Null);
    let both = h.ok("pipe", json!({ "ids": [a.clone(), b.clone()] }));
    assert_eq!(reported(&both).len(), 2, "a pipe of two members that meet the group reports one answer: {both}");
    let bdone = h.done(&b);
    assert!(!text(&h.read_all(&bdone["stdout"])).contains("TEMPLATE-VALUE"), "{bdone}");
    h.done(&a);
    // The member that NAMES the held name resolves them apart: only the other is unapplied.
    let named = spawn(&mut h, json!(["cat", ".env"]), json!([{ "arg": 1 }]));
    let plain = spawn(&mut h, json!(["cat", ".env.example"]), Value::Null);
    let apart = h.ok("pipe", json!({ "ids": [plain.clone(), named.clone()] }));
    let u = reported(&apart);
    assert_eq!(u.len(), 1, "the member that named the held name was reported as unapplied: {apart}");
    assert_eq!(u[0]["link"], json!(r.join(".env")), "{apart}");
    let ndone = h.done(&named);
    assert!(
        text(&h.read_all(&ndone["stdout"])).contains("TEMPLATE-VALUE"),
        "the naming member could not read: {ndone}"
    );
    h.done(&plain);
    h.close();
}

// --- 8. the write side: a rename needs no read, so an unapplied show must release no write ---

/// `script` by `sh -c` in `cwd`, with the person's list when given: the facts, the stdout and the stderr as text. The
/// script is not wrapped, so a refused command's own error stays in the stderr the row reads.
fn shell(h: &mut Host, cwd: &Path, script: &str, hide: Option<Value>) -> (Value, String, String) {
    let mut args = json!({ "argv": ["sh", "-c", script], "cwd": cwd });
    if let Some(list) = hide {
        args["hideList"] = list;
    }
    let (f, _s, d) = h.run_facts(args);
    (f, text(&h.read_all(&d["stdout"])), text(&h.read_all(&d["stderr"])))
}

/// What a rename and a hardlink of a held file fail with on this platform. macOS refuses both in the profile
/// (EPERM). On Linux a root-top held file is a bind of `/dev/null`: a rename crosses a mount point (`EBUSY`) and a
/// hardlink crosses mounts (`EXDEV`). `docs/SANDBOX.md`, "a held file cannot be renamed".
fn refusal_messages() -> (&'static str, &'static str) {
    if cfg!(target_os = "macos") {
        ("Operation not permitted", "Operation not permitted")
    } else {
        ("Device or resource busy", "Invalid cross-device link")
    }
}

/// The control both write rows need: the call can rename in this root, so a refusal below is the hold. With a hide, the
/// list is a real one on another file, so the refusal is never "the list stops writes". Made in its own root so the
/// shape the row measures is untouched.
fn a_rename_is_possible_here(with_a_hide: bool) {
    let (_d, r) = root();
    std::fs::write(r.join("notes.txt"), "NOTES\n").unwrap();
    let hide = with_a_hide.then(|| {
        std::fs::write(r.join("secret.txt"), "PLAIN-SECRET\n").unwrap();
        json!([entry("h1", "hide", r.join("secret.txt"))])
    });
    let Some(mut h) = configured(&[&r]) else { return };
    let (_f, out, err) = shell(&mut h, &r, "mkdir -p sub; mv notes.txt sub/x; echo CODE=$?; cat sub/x", hide);
    assert!(
        out.contains("CODE=0") && out.contains("NOTES"),
        "the control: an ordinary file must rename here: {out} {err}"
    );
    h.close();
}

/// At 959035f this row reds on the first attempt: a `show` of the template whose group stays held is reported as
/// unapplied (`unappliedShows`) but still carries its write allow, so the rename lands. The template is then read at
/// `sub/x` — a name no literal denies — and the same holds for a hardlink. The control below shows every held member:
/// the group releases and the move reads, which is what makes the refusal the group rule rather than "the call cannot
/// write". The `write: "roots"` envelope is not the shape here: its name-immutable top level refuses the rename
/// whatever the show.
#[test]
fn an_unapplied_show_releases_no_write_so_a_linked_template_cannot_be_moved_or_linked_out() {
    for (label, script) in [
        ("moved", "mkdir -p sub; mv .env.example sub/x; echo CODE=$?; cat sub/x"),
        ("hardlinked", "mkdir -p sub; ln .env.example sub/l; echo CODE=$?; cat sub/l"),
    ] {
        let (_d, r) = linked_template();
        let Some(mut h) = configured(&[&r]) else { return };
        let shown = json!([entry("s1", "show", r.join(".env.example"))]);
        let (f, out, err) = shell(&mut h, &r, script, Some(shown));
        assert!(!out.contains("TEMPLATE-VALUE"), "a template whose show was not applied was {label} and read: {out}");
        assert!(out.contains("CODE=") && !out.contains("CODE=0"), "the show let the template be {label}: {out} {err}");
        let u = unapplied(&f);
        assert_eq!(u.len(), 1, "positive control: this row is about a show the group rule left unapplied: {f}");
        assert_eq!(u[0]["link"], json!(r.join(".env")), "the report names another path than the held name: {f}");
        assert!(r.join(".env.example").is_file(), "the template is not at its own name after being {label}");
        assert_eq!(
            std::fs::read(r.join(".env.example")).unwrap(),
            b"TEMPLATE-VALUE\n",
            "the template changed: {label}"
        );
        assert!(
            !r.join("sub/x").exists() && !r.join("sub/l").exists(),
            "a name nothing holds was made from the template: {label}"
        );
        assert_eq!(std::fs::read_link(r.join(".env")).unwrap(), Path::new(".env.example"), "the held name changed");
        h.close();
    }
    // The control: showing every held member releases the group, so the same script moves and reads the template.
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let both = json!([entry("s1", "show", r.join(".env")), entry("s2", "show", r.join(".env.example"))]);
    let script = "mkdir -p sub; mv .env.example sub/x; echo CODE=$?; cat sub/x";
    let (f, out, err) = shell(&mut h, &r, script, Some(both));
    assert_eq!(unapplied(&f).len(), 0, "a releasing show is reported as unapplied: {f}");
    assert!(
        out.contains("CODE=0") && out.contains("TEMPLATE-VALUE"),
        "a released group must move and read: {out} {err}"
    );
    h.close();
}

/// With NO rules at all the group is a default hold: the template may not be renamed or hardlinked to a name nothing
/// holds, and the held-name link may not be HARDLINKED, on either platform. Renaming or REMOVING the link itself is
/// refused on macOS but works on Linux (the stated limit in issue #64, asserted as today's outcome here). The assertions
/// are the outcome (nothing read, nothing made, the template at its own name) plus the platform's measured refusal, so a
/// refusal by another mechanism reds instead of being credited to the hold.
#[test]
fn a_call_with_no_rules_cannot_move_or_link_a_linked_template_out_of_its_hold() {
    a_rename_is_possible_here(false);
    let (busy, xdev) = refusal_messages();
    for (label, cmd, want) in [
        ("moved", "mkdir -p sub; mv .env.example sub/x", busy),
        ("hardlinked", "mkdir -p sub; ln .env.example sub/l", xdev),
    ] {
        let (_d, r) = linked_template();
        let Some(mut h) = configured(&[&r]) else { return };
        let (f, out, err) = shell(&mut h, &r, &format!("{cmd}; echo CODE=$?"), None);
        assert!(!out.contains("TEMPLATE-VALUE"), "a linked template was {label} and read: {out}");
        assert!(out.contains("CODE=") && !out.contains("CODE=0"), "a linked template was {label}: {out} {err}");
        assert!(err.contains(want), "refused by another mechanism than measured ({label}): {err}");
        assert!(r.join(".env.example").is_file(), "the template is not at its own name after being {label}");
        assert_eq!(std::fs::read(r.join(".env.example")).unwrap(), b"TEMPLATE-VALUE\n", "{label}");
        assert!(r.join(".env").symlink_metadata().is_ok(), "the held name is gone after being {label}");
        assert!(
            !r.join("sub/x").exists() && !r.join("sub/y").exists() && !r.join("sub/l").exists(),
            "a name was made from a held file: {label}"
        );
        let held = f["hiddenSecrets"].as_array().unwrap();
        assert!(
            held.contains(&json!(r.join(".env.example"))) && held.contains(&json!(r.join(".env"))),
            "the pair the call cannot read is not what the facts say is held ({label}): {f}"
        );
        h.close();
    }
    // The HELD-NAME link itself: macOS refuses the rename (its profile holds the path by literal, EPERM). Linux does
    // not — a root-top held file is a bind of `/dev/null`, and the link that NAMES it is never masked (a symlink is not
    // something bwrap can bind over; the bind lands on its target), so renaming the link is an ordinary dentry change.
    // A STATED LIMIT, not a repaired behaviour: the leg below asserts TODAY's outcome on Linux so this row goes red on
    // the repair. The gap and its follow-up are issue #64, owner files-host (SANDBOX.md, "a held file cannot be
    // renamed"). The same call then READS the template through a name the move left in the root (`y`, whose relative
    // target `.env.example` still resolves): the mask on the target is what it must answer to, not the held name. The
    // next call after the move is still held — by the session's memory of the inode, not a name — and is refused:
    // `after_the_held_name_link_is_moved...` below.
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let (f, out, err) = shell(&mut h, &r, "mv .env y; echo CODE=$?; cat y .env.example; echo READ=$?", None);
    assert!(!out.contains("TEMPLATE-VALUE"), "the held-name link was moved and the template read: {out}");
    if cfg!(target_os = "macos") {
        assert!(out.contains("CODE=") && !out.contains("CODE=0"), "macOS moved a held-name link: {out} {err}");
        assert!(err.contains(busy), "refused by another mechanism than measured: {err}");
        assert!(r.join(".env").symlink_metadata().is_ok(), "the held name is gone after being moved");
        assert!(r.join("y").symlink_metadata().is_err(), "a name was made from the held-name link");
    } else {
        // Measured on CI's ubuntu job (2026-12-01): CODE=0, the link lands at `y`. Rewrite to the macOS leg's refusal
        // when #64 is repaired. The same call's read of the template (through `y` and `.env.example`, both rooted) is
        // REFUSED, once per operand ("cat: y: Permission denied", "cat: .env.example: Permission denied"), so the mask
        // on the target is what answers, not the held name. The measured `$?` after two denied operands is 2; why it is
        // 2 rather than 1 is unexplained (GNU cat reports one failure status, and the one-operand leg below measured 1).
        // If a leg ever shows the VALUE here, the limit line changes from "next call" to "this call".
        assert!(
            out.contains("CODE=0"),
            "Linux: the held-name link was not movable; the stated limit changed (#64): {out} {err}"
        );
        assert!(r.join("y").symlink_metadata().is_ok(), "the link was not moved: {out} {err}");
        assert_eq!(std::fs::read_link(r.join("y")).unwrap(), Path::new(".env.example"), "the link's target changed");
        assert!(r.join(".env").symlink_metadata().is_err(), "the link is still at its held name: {out} {err}");
        assert!(
            out.trim() == "CODE=0\nREAD=2",
            "Linux: the same call's read of the held template was not the refused read measured (CODE=0, READ=2): {out} {err}"
        );
        assert!(
            err.contains("Permission denied") && !err.contains("TEMPLATE-VALUE"),
            "the read within the call was refused by another mechanism than measured, or printed the template: {err}"
        );
    }
    assert!(r.join(".env.example").is_file(), "the template is not at its own name after being moved");
    assert_eq!(std::fs::read(r.join(".env.example")).unwrap(), b"TEMPLATE-VALUE\n", "the template changed");
    // The facts are the call's own start: the pair it reported held is the pair the default hold names, whether or not
    // the link survived the call.
    let held = f["hiddenSecrets"].as_array().unwrap();
    assert!(
        held.contains(&json!(r.join(".env.example"))) && held.contains(&json!(r.join(".env"))),
        "the pair the call cannot read is not what the facts say is held: {f}"
    );
    h.close();
    // A HARDLINK of the held-name link itself: macOS refuses it (EPERM). Linux does not — GNU `ln` hardlinks the symlink
    // itself (`linkat` without `AT_SYMLINK_FOLLOW`), and the link is never masked (the same cause as the rename above,
    // issue #64, owner files-host), so `l`, made in the ROOT, is a second symlink inode with the same relative target,
    // which resolves there. Unlike the rename, the hold STAYS: `.env` is still at its name, so the next call still holds
    // the template and this row adds no second half. The same call then READS the template through `l` and
    // `.env.example`, both rooted: the mask on the target must answer, not the held name. A STATED LIMIT: asserts
    // today's outcome on Linux, red on the repair; the macOS leg is unchanged.
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let (f, out, err) = shell(&mut h, &r, "ln .env l; echo CODE=$?; cat l .env.example; echo READ=$?", None);
    assert!(!out.contains("TEMPLATE-VALUE"), "the held-name link was hardlinked and the template read: {out}");
    if cfg!(target_os = "macos") {
        assert!(out.contains("CODE=") && !out.contains("CODE=0"), "macOS hardlinked a held-name link: {out} {err}");
        assert!(err.contains(xdev), "refused by another mechanism than measured: {err}");
        assert!(r.join("l").symlink_metadata().is_err(), "a name was made from the held-name link");
    } else {
        assert!(
            out.contains("CODE=0"),
            "Linux: the held-name link was not hardlinkable; the stated limit changed (#64): {out} {err}"
        );
        assert!(r.join("l").symlink_metadata().is_ok(), "the link was not hardlinked: {out} {err}");
        assert_eq!(
            std::fs::read_link(r.join("l")).unwrap(),
            Path::new(".env.example"),
            "the hardlinked name's target changed"
        );
        assert!(r.join(".env").symlink_metadata().is_ok(), "the held name is gone after being hardlinked: {out} {err}");
        // The same call's read is refused as the rename leg's was measured to be. THIS leg's own exit is unmeasured on
        // CI (the rename assert panicked before it), so it pins the exact two-stamp shape and a NONZERO read, never a
        // guessed number: only the read's exit may vary, and nothing but the two stamps may be printed.
        let read_exit = out.trim().strip_prefix("CODE=0\nREAD=").unwrap_or("");
        assert!(
            !read_exit.is_empty() && read_exit.chars().all(|c| c.is_ascii_digit()) && read_exit != "0",
            "Linux: the same call's read of the held template was not refused (CODE=0, a nonzero READ): {out} {err}"
        );
        assert!(
            err.contains("Permission denied") && !err.contains("TEMPLATE-VALUE"),
            "the read within the call was refused by another mechanism than measured, or printed the template: {err}"
        );
    }
    assert_eq!(std::fs::read(r.join(".env.example")).unwrap(), b"TEMPLATE-VALUE\n", "the template changed");
    let held = f["hiddenSecrets"].as_array().unwrap();
    assert!(
        held.contains(&json!(r.join(".env.example"))) && held.contains(&json!(r.join(".env"))),
        "the pair the call cannot read is not what the facts say is held: {f}"
    );
    h.close();
    // A REMOVAL of the held-name link (`rm .env`): the third dentry change, with the same split as the rename. macOS
    // refuses it — the link's `deny file-write*` literal covers unlink, EPERM "Operation not permitted" — and `.env`
    // stays a symlink to the template. Linux does not: the link is never masked (issue #64, owner files-host), so `.env`
    // is gone and the template unchanged. The same call then READS the template by `.env.example` itself, which still
    // resolves in the root: the mask on the target must answer, not the held name. The next call after the removal is
    // still held by the session's memory of the inode and is refused: `after_the_held_name_link_is_removed...` below.
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let (f, out, err) = shell(&mut h, &r, "rm .env; echo CODE=$?; cat .env.example; echo READ=$?", None);
    assert!(!out.contains("TEMPLATE-VALUE"), "removing the held-name link printed the template: {out}");
    if cfg!(target_os = "macos") {
        assert!(out.contains("CODE=") && !out.contains("CODE=0"), "macOS removed a held-name link: {out} {err}");
        assert!(err.contains(busy), "refused by another mechanism than measured: {err}");
        assert_eq!(std::fs::read_link(r.join(".env")).unwrap(), Path::new(".env.example"), "the held name changed");
    } else {
        // Measured on CI's ubuntu job (2026-12-01): CODE=0, `.env` gone; rewrite to the macOS leg's refusal when #64 is
        // repaired. The same call's read of the template is REFUSED ("cat: .env.example: Permission denied"), and this
        // is the script the Linux-only row below runs, measured there as `READ=1`; a VALUE here would change the limit
        // line from "next call" to "this call".
        assert!(
            out.trim() == "CODE=0\nREAD=1",
            "the removal printed more than its two stamps, or the same call's read was not the refused read measured (CODE=0, READ=1): {out} {err}"
        );
        assert!(
            err.contains("Permission denied") && !err.contains("TEMPLATE-VALUE"),
            "the read within the call was refused by another mechanism than measured, or printed the template: {err}"
        );
        assert!(r.join(".env").symlink_metadata().is_err(), "the link is still at its held name: {out} {err}");
    }
    assert!(r.join(".env.example").is_file(), "the template is not at its own name after the removal");
    assert_eq!(std::fs::read(r.join(".env.example")).unwrap(), b"TEMPLATE-VALUE\n", "the template changed");
    let held = f["hiddenSecrets"].as_array().unwrap();
    assert!(
        held.contains(&json!(r.join(".env.example"))) && held.contains(&json!(r.join(".env"))),
        "the pair the call cannot read is not what the facts say is held: {f}"
    );
    h.close();
}

/// The second half of the gap above, reachable only on Linux: once the held-name link has been renamed out of the root,
/// no held NAME reaches the template — but the session held the template's inode in the first call, so the NEXT call
/// holds a root-top file with that inode under any name and refuses the read. This is the #64 repair's whole point: the
/// link change succeeds, and the session is not widened by it.
#[cfg(target_os = "linux")]
#[test]
fn after_the_held_name_link_is_moved_the_next_call_still_cannot_read_the_template() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    // Call 1: the rename needs no read, and the link that names the held target is not masked. The call then reads the
    // template through `y` (the moved link, its relative target still rooted) and `.env.example` itself: nothing, while
    // the mask is mounted for this call.
    let (f1, out1, err1) = shell(&mut h, &r, "mv .env y; echo CODE=$?; cat y .env.example; echo READ=$?", None);
    assert!(out1.contains("CODE=0"), "the first call cannot move the link: {out1} {err1}");
    assert!(
        !out1.contains("TEMPLATE-VALUE"),
        "the first call read the held template through a name in the root: {out1} {err1}"
    );
    // Measured on CI (2026-12-01): CODE=0, the link lands at y; the same call's read is REFUSED once per operand
    // ("cat: y: Permission denied", "cat: .env.example: Permission denied"), and `$?` after two denied operands is 2.
    // Why 2 rather than 1 is unexplained (GNU cat reports one failure status; the one-operand legs measured 1).
    assert!(
        out1.trim() == "CODE=0\nREAD=2",
        "the first call's read of the held template was not the refused read measured (CODE=0, READ=2): {out1} {err1}"
    );
    assert!(
        err1.contains("Permission denied") && !err1.contains("TEMPLATE-VALUE"),
        "the read within the call was refused by another mechanism than measured, or printed the template: {err1}"
    );
    let held1 = f1["hiddenSecrets"].as_array().unwrap();
    assert!(
        held1.contains(&json!(r.join(".env.example"))) && held1.contains(&json!(r.join(".env"))),
        "positive control: the first call still reports the pair held: {f1}"
    );
    // Call 2: `.env` is gone from the root, and the session's memory holds the template's inode, so the read is
    // refused even though no held name reaches it. The facts name it held; no show was put, so nothing is unapplied.
    let (f2, out2, err2) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", None);
    assert!(
        out2.trim() == "CODE=1",
        "the later call's read of the template was not the refused read measured (CODE=1): {out2} {err2}"
    );
    assert!(
        err2.contains("Permission denied") && !err2.contains("TEMPLATE-VALUE"),
        "the read was refused by another mechanism than measured, or printed the template: {err2}"
    );
    let held2 = f2["hiddenSecrets"].as_array().unwrap();
    assert!(
        held2.contains(&json!(r.join(".env.example"))),
        "the later call does not report the template it was held from: {f2}"
    );
    assert!(
        !held2.contains(&json!(r.join(".env"))),
        "a name no longer reaching the template is still reported held: {f2}"
    );
    assert_eq!(unapplied(&f2).len(), 0, "a call with no show reports an unapplied one: {f2}");
    h.close();
}

/// The removal's second half, also Linux-only: once the held-name link is gone, no held name reaches the template, and
/// the session's memory of its inode holds it in the NEXT call all the same. The removal succeeds on Linux; what the
/// repair adds is that the session is not widened by it.
#[cfg(target_os = "linux")]
#[test]
fn after_the_held_name_link_is_removed_the_next_call_still_cannot_read_the_template() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    // Call 1: the unlink is a dentry change on a link no mask lands on; the call then reads the template by its own
    // name, which still resolves, and the mask on the target answers.
    let (f1, out1, err1) = shell(&mut h, &r, "rm .env; echo CODE=$?; cat .env.example; echo READ=$?", None);
    assert!(out1.contains("CODE=0"), "the first call cannot remove the link: {out1} {err1}");
    assert!(
        !out1.contains("TEMPLATE-VALUE"),
        "the first call read the held template through a name in the root: {out1} {err1}"
    );
    // Measured on CI (2026-12-01): CODE=0; the same call's read is REFUSED ("cat: .env.example: Permission denied")
    // and `$?` after the one denied operand is 1, as the in-test removal leg above measured the same script.
    assert!(
        out1.trim() == "CODE=0\nREAD=1",
        "the first call's read of the held template was not the refused read measured (CODE=0, READ=1): {out1} {err1}"
    );
    assert!(
        err1.contains("Permission denied") && !err1.contains("TEMPLATE-VALUE"),
        "the read within the call was refused by another mechanism than measured, or printed the template: {err1}"
    );
    let held1 = f1["hiddenSecrets"].as_array().unwrap();
    assert!(
        held1.contains(&json!(r.join(".env.example"))) && held1.contains(&json!(r.join(".env"))),
        "positive control: the first call still reports the pair held: {f1}"
    );
    // Call 2: `.env` is gone from the root, and the session's memory holds the template's inode, so the read is
    // refused even though no held name reaches it. The facts name it held; no show was put, so nothing is unapplied.
    let (f2, out2, err2) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", None);
    assert!(
        out2.trim() == "CODE=1",
        "the later call's read of the template was not the refused read measured (CODE=1): {out2} {err2}"
    );
    assert!(
        err2.contains("Permission denied") && !err2.contains("TEMPLATE-VALUE"),
        "the read was refused by another mechanism than measured, or printed the template: {err2}"
    );
    let held2 = f2["hiddenSecrets"].as_array().unwrap();
    assert!(
        held2.contains(&json!(r.join(".env.example"))),
        "the later call does not report the template it was held from: {f2}"
    );
    assert!(
        !held2.contains(&json!(r.join(".env"))),
        "a name no longer reaching the template is still reported held: {f2}"
    );
    assert_eq!(unapplied(&f2).len(), 0, "a call with no show reports an unapplied one: {f2}");
    h.close();
}

/// A person's `hide` holds a plain file the same way for a rename and a hardlink, and the same list leaves its
/// neighbour writable: the refusal is the rule, not the list. The default hold above is by NAME (a dotenv name);
/// this is the rule side.
#[test]
fn a_call_cannot_move_or_link_a_file_the_person_hid() {
    let hide_at = |r: &Path| json!([entry("h1", "hide", r.join("secret.txt"))]);
    a_rename_is_possible_here(true);
    let (busy, xdev) = refusal_messages();
    for (label, cmd, want) in [
        ("moved", "mkdir -p sub; mv secret.txt sub/x", busy),
        ("hardlinked", "mkdir -p sub; ln secret.txt sub/l", xdev),
    ] {
        let (_d, r) = root();
        std::fs::write(r.join("secret.txt"), "PLAIN-SECRET\n").unwrap();
        std::fs::write(r.join("notes.txt"), "NOTES\n").unwrap();
        let Some(mut h) = configured(&[&r]) else { return };
        let (f, out, err) = shell(&mut h, &r, &format!("{cmd}; echo CODE=$?"), Some(hide_at(&r)));
        assert!(!out.contains("PLAIN-SECRET"), "a hidden file was {label} and read: {out}");
        assert!(out.contains("CODE=") && !out.contains("CODE=0"), "a hidden file was {label}: {out} {err}");
        assert!(err.contains(want), "refused by another mechanism than measured ({label}): {err}");
        assert_eq!(std::fs::read(r.join("secret.txt")).unwrap(), b"PLAIN-SECRET\n", "the hidden file changed: {label}");
        assert!(!r.join("sub/x").exists() && !r.join("sub/l").exists(), "a name was made from a hidden file: {label}");
        assert!(
            f["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join("secret.txt"))),
            "the hidden file is not in the facts: {f}"
        );
        h.close();
    }
}

// --- 9. the session's memory: a link change does not release the file within the session ---

/// The show side of the repair: a standing `show .env.example` is unapplied in the call that renames or removes the
/// held name (the held name still reaches the template then), and stays unapplied after it, now reported `heldEarlier`
/// against the template itself. The next call's read is refused either way — no show releases a file the session held
/// earlier once no held name reaches it (PROTOCOL.md, "A file held earlier in the session stays held").
#[cfg(target_os = "linux")]
#[test]
fn a_standing_show_does_not_release_a_template_the_session_held_earlier() {
    for (label, change) in [("removed", "rm .env"), ("moved", "mv .env y")] {
        let (_d, r) = linked_template();
        let Some(mut h) = configured(&[&r]) else { return };
        let list = json!([entry("s1", "show", r.join(".env.example"))]);
        // Call 1: the show is unapplied while the held name reaches the template, and the dentry change is not refused.
        let (f1, out1, err1) = shell(&mut h, &r, &format!("{change}; echo CODE=$?"), Some(list.clone()));
        assert!(out1.contains("CODE=0"), "{label}: the call could not {change}: {out1} {err1}");
        let u1 = unapplied(&f1);
        assert_eq!(u1.len(), 1, "{label}: positive control, the first call's show is unapplied: {f1}");
        assert_eq!(
            u1[0]["link"],
            json!(r.join(".env")),
            "{label}: the show is not reported against the held name: {f1}"
        );
        assert!(u1[0].get("heldEarlier").is_none(), "{label}: a held NAME reported a file as held earlier: {f1}");
        // Call 2: no held name reaches the template now, and the same show still releases nothing.
        let (f2, out2, err2) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", Some(list.clone()));
        assert!(
            out2.trim() == "CODE=1",
            "{label}: the later call's read of the template was not refused (CODE=1): {out2} {err2}"
        );
        assert!(
            err2.contains("Permission denied") && !err2.contains("TEMPLATE-VALUE"),
            "{label}: the read was refused by another mechanism than measured, or printed the template: {err2}"
        );
        let u2 = unapplied(&f2);
        assert_eq!(u2.len(), 1, "{label}: the standing show that was not applied is not reported: {f2}");
        assert_eq!(u2[0]["id"], json!("s1"), "{label}: {f2}");
        assert_eq!(
            u2[0]["link"],
            json!(r.join(".env.example")),
            "{label}: the report does not name the file the session held earlier: {f2}"
        );
        assert_eq!(
            u2[0]["heldEarlier"],
            json!(true),
            "{label}: the report does not say the session held it earlier: {f2}"
        );
        assert!(u2[0].get("heldBy").is_none(), "{label}: a default hold must not name a rule: {f2}");
        let held2 = f2["hiddenSecrets"].as_array().unwrap();
        assert!(
            held2.contains(&json!(r.join(".env.example"))),
            "{label}: the facts do not name the template held: {f2}"
        );
        h.close();
    }
    // A show of the whole FAMILY after the move (`show .env*`) releases nothing either: only the template matches now.
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let (_f1, out1, err1) = shell(&mut h, &r, "mv .env y; echo CODE=$?", None);
    assert!(out1.contains("CODE=0"), "the call could not move the link: {out1} {err1}");
    let (f2, out2, err2) =
        shell(&mut h, &r, "cat .env.example; echo CODE=$?", Some(json!([entry("s1", "show", r.join(".env*"))])));
    assert!(
        out2.trim() == "CODE=1" && !err2.contains("TEMPLATE-VALUE"),
        "a family show released the template: {out2} {err2}"
    );
    let u = unapplied(&f2);
    assert_eq!(u.len(), 1, "a show of the family is not reported as unapplied: {f2}");
    assert_eq!(u[0]["link"], json!(r.join(".env.example")), "{f2}");
    assert_eq!(u[0]["heldEarlier"], json!(true), "{f2}");
    h.close();
}

/// A hardlink of the held NAME leaves `.env` at its name, so the template is still reached by a held name in the next
/// call: the standing show is reported against `.env` by the group rule, never as `heldEarlier`. Pinned so the memory
/// cannot quietly take over the shape it was not built for.
#[cfg(target_os = "linux")]
#[test]
fn a_hardlink_of_the_held_name_keeps_the_show_against_the_held_name() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let list = json!([entry("s1", "show", r.join(".env.example"))]);
    let (f1, out1, err1) = shell(&mut h, &r, "ln .env l; echo CODE=$?", Some(list.clone()));
    assert!(out1.contains("CODE=0"), "the call could not hardlink the held name: {out1} {err1}");
    let u1 = unapplied(&f1);
    assert_eq!(u1.len(), 1, "{f1}");
    assert_eq!(u1[0]["link"], json!(r.join(".env")), "{f1}");
    let (f2, out2, err2) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", Some(list));
    assert!(out2.trim() == "CODE=1", "the later call's read was not refused: {out2} {err2}");
    assert!(err2.contains("Permission denied") && !err2.contains("TEMPLATE-VALUE"), "{err2}");
    let u2 = unapplied(&f2);
    assert_eq!(u2.len(), 1, "{f2}");
    assert_eq!(
        u2[0]["link"],
        json!(r.join(".env")),
        "the hardlink changed which name the show is reported against: {f2}"
    );
    assert!(u2[0].get("heldEarlier").is_none(), "a file a held name still reaches is reported held earlier: {f2}");
    h.close();
}

/// The stated limit (#64's repair does not outlive the session): a NEW host on the same root has no memory, and after
/// the link moved the template is an ordinary readable file. PROTOCOL.md: "A new session starts with nothing held
/// earlier."
#[cfg(target_os = "linux")]
#[test]
fn a_fresh_session_after_the_move_reads_the_template() {
    let (_d, r) = linked_template();
    let Some(mut h1) = configured(&[&r]) else { return };
    let (_f1, out1, err1) = shell(&mut h1, &r, "mv .env y; echo CODE=$?", None);
    assert!(out1.contains("CODE=0"), "the first session could not move the link: {out1} {err1}");
    h1.close();
    let Some(mut h2) = configured(&[&r]) else { return };
    let (f2, out2, err2) = shell(&mut h2, &r, "cat .env.example; echo CODE=$?", None);
    assert!(
        out2.trim() == "TEMPLATE-VALUE\nCODE=0",
        "the fresh session cannot read the template; the stated limit changed (#64): {out2} {err2}"
    );
    assert!(
        !f2["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
        "the fresh session reports a template it never held: {f2}"
    );
    assert_eq!(unapplied(&f2).len(), 0, "{f2}");
    h2.close();
}

/// The stated limit the coordinator asked to pin (SANDBOX.md, "Limits, said plainly"): a person who SHOWS both names
/// in the call that removes the link releases the file, and the release is the session's memory forgetting it — so the
/// next call, with the shows gone, reads the template as an ordinary file. Both spellings of "both names" are measured.
///
/// Each iteration OPENS with a no-show call, so the template's inode is in the memory before the shows meet it: the
/// row measures the FORGET (session.rs's prune), not the absence of a record. Delete that prune loop and the final
/// read here is refused — which is what makes the limit a limit rather than a hole.
#[cfg(target_os = "linux")]
#[test]
fn showing_both_names_in_the_call_that_removes_the_link_forgets_it_for_the_session() {
    for (label, both) in [("two shows", 0), ("a family show", 1)] {
        let (_d, r) = linked_template();
        let Some(mut h) = configured(&[&r]) else { return };
        let (f0, out0, err0) = shell(&mut h, &r, "cat .env.example 2>/dev/null; echo CODE=$?", None);
        assert!(out0.trim() == "CODE=1", "{label}: the opening no-show call read the template: {out0} {err0}");
        assert!(
            f0["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
            "{label}: the opening no-show call does not report the template held, so no inode was recorded: {f0}"
        );
        let list = if both == 0 {
            json!([entry("s1", "show", r.join(".env")), entry("s2", "show", r.join(".env.example"))])
        } else {
            json!([entry("s1", "show", r.join(".env*"))])
        };
        let (f1, out1, err1) = shell(&mut h, &r, "rm .env; echo CODE=$?", Some(list));
        assert!(out1.contains("CODE=0"), "{label}: a released pair must be removable: {out1} {err1}");
        assert_eq!(unapplied(&f1).len(), 0, "{label}: a released pair is reported unapplied: {f1}");
        assert!(r.join(".env").symlink_metadata().is_err(), "{label}: the link is still there: {out1}");
        let (f2, out2, err2) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", None);
        assert!(
            out2.trim() == "TEMPLATE-VALUE\nCODE=0",
            "{label}: the stated limit changed, a released file still read as held: {out2} {err2}"
        );
        assert!(
            !f2["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
            "{label}: the released file is still reported held: {f2}"
        );
        h.close();
    }
}

/// The other order: the shows are removed while `.env` still exists, so the next call holds the group again and the
/// session records the inode again; the call after that removes the link, and the read after THAT is refused. This is
/// the limit's boundary: what makes the release above a limit is that it forgets the file, not the order of shows.
#[cfg(target_os = "linux")]
#[test]
fn removing_the_shows_while_the_link_exists_reholds_it_for_the_session() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let both = json!([entry("s1", "show", r.join(".env")), entry("s2", "show", r.join(".env.example"))]);
    // Call 1: both shown, released; the session forgets the file.
    let (_f1, out1, err1) = shell(&mut h, &r, "echo SHOWN", Some(both));
    assert!(out1.contains("SHOWN"), "{out1} {err1}");
    // Call 2: no shows, `.env` still there: the group is held again and the inode recorded.
    let (f2, out2, err2) = shell(&mut h, &r, "cat .env.example 2>/dev/null; echo CODE=$?", None);
    assert!(out2.trim() == "CODE=1", "the re-held call read the template: {out2} {err2}");
    assert!(
        f2["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
        "the re-held call does not report the template: {f2}"
    );
    // Call 3: the link is removed (a dentry change Linux cannot refuse).
    let (_f3, out3, err3) = shell(&mut h, &r, "rm .env; echo CODE=$?", None);
    assert!(out3.contains("CODE=0"), "the link was not removable: {out3} {err3}");
    // Call 4: the read after that is refused, from the memory call 2 recorded.
    let (f4, out4, err4) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", None);
    assert!(out4.trim() == "CODE=1", "the read after the removal was not refused: {out4} {err4}");
    assert!(err4.contains("Permission denied") && !err4.contains("TEMPLATE-VALUE"), "{err4}");
    assert!(
        f4["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
        "the read after the removal does not report the template: {f4}"
    );
    h.close();
}

/// One pipe of two stages, then a later call that moves the link and a further one that reads the template with no
/// list. `first_both`/`second_both` decide which stage carries both shows (the other stage has no list). The stages
/// read nothing, so the pipe's own answer is not what is measured: the memory it leaves and the read after it are.
#[cfg(target_os = "linux")]
fn pipe_then_move_then_read(first_both: bool, second_both: bool) -> Option<(PathBuf, Value, String, String)> {
    let (_d, r) = linked_template();
    let mut h = configured(&[&r])?;
    let both = json!([entry("s1", "show", r.join(".env")), entry("s2", "show", r.join(".env.example"))]);
    let spawn_stage = |h: &mut Host, shows: bool, tag: &str| {
        let mut args = json!({ "argv": ["sh", "-c", format!("printf {tag}")], "cwd": r });
        if shows {
            args["hideList"] = both.clone();
        }
        h.ok("spawn", args)["id"].as_str().unwrap().to_string()
    };
    let a = spawn_stage(&mut h, first_both, "A");
    let b = spawn_stage(&mut h, second_both, "B");
    h.ok("pipe", json!({ "ids": [a.clone(), b.clone()] }));
    h.done(&b);
    h.done(&a);
    // A later call moves the link (a dentry change Linux cannot refuse); a further one reads the template with no list.
    let (_fm, outm, errm) = shell(&mut h, &r, "mv .env y; echo CODE=$?", None);
    assert!(outm.contains("CODE=0"), "the link was not movable after the pipe: {outm} {errm}");
    let (f, out, err) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", None);
    h.close();
    Some((r, f, out, err))
}

/// Pipe row (reviews-2, comment 7339920076): the stages fold into the session's memory together, HELD WINNING, whatever
/// their order. Stage 1 shows both names and stage 2 shows none; a later call moves the link, and the read after it is
/// refused. Before 5d4c495 this order held already, and the row pins it so the fold is measured in both directions.
#[cfg(target_os = "linux")]
#[test]
fn a_pipe_of_both_shown_then_no_shows_keeps_the_template_held() {
    let Some((r, f, out, err)) = pipe_then_move_then_read(true, false) else { return };
    assert!(out.trim() == "CODE=1", "the read after the pipe's move was not refused: {out} {err}");
    assert!(err.contains("Permission denied") && !err.contains("TEMPLATE-VALUE"), "{err}");
    assert!(
        f["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
        "the read after the pipe does not report the template: {f}"
    );
}

/// Pipe row (files-host): the FIRST call of a session is a pipe whose LAST stage fails at launch. The stages before it
/// started and ran — stage 1 shows both names, stage 2 moves the held-name link — so their recalls are the session's
/// memory even though the pipe answers an error. Before 6bf91f1 the failure return skipped `remember`, so none of the
/// pipe's stages was remembered and the later read answered the template.
///
/// The failing stage is made to fail only AFTER stage 2's `mv` has run: its launch re-hashes every pin in order, each
/// at the 16 MiB pin cap, and only the LAST was changed after its facts were read, so `PinChanged` is answered after
/// ~240 MiB of hashing — a window the `mv` wins on any schedule. `y` existing is the proof the move ran: when it does
/// not, the row FAILS rather than passing on the held-name link the move would have removed.
#[cfg(target_os = "linux")]
#[test]
fn a_pipe_whose_last_stage_fails_at_launch_keeps_the_recalls_of_the_stages_that_ran() {
    const PINS: usize = 16;
    const PIN_BYTES: u64 = 16 << 20; // facts::MAX_PIN_BYTES: a larger file is not pinned at all
    let (_d, r) = linked_template();
    let pins: Vec<PathBuf> = (0..PINS)
        .map(|i| {
            let p = r.join(format!("pin{i}.bin"));
            std::fs::File::create(&p).unwrap().set_len(PIN_BYTES).unwrap();
            p
        })
        .collect();
    let Some(mut h) = configured(&[&r]) else { return };
    let both = json!([entry("s1", "show", r.join(".env")), entry("s2", "show", r.join(".env.example"))]);
    let id = |h: &mut Host, args: Value| h.ok("spawn", args)["id"].as_str().unwrap().to_string();
    // Stage 1 shows both names; stage 2 moves the held-name link; stage 3 is pinned on every file and will fail.
    let a = id(&mut h, json!({ "argv": ["sh", "-c", "printf A"], "cwd": r, "hideList": both }));
    let b = id(&mut h, json!({ "argv": ["sh", "-c", "mv .env y"], "cwd": r }));
    let mut argv = vec![json!("sh"), json!("-c"), json!("printf C")];
    let mut path_args = Vec::new();
    for (i, p) in pins.iter().enumerate() {
        argv.push(json!(p));
        path_args.push(json!({ "arg": i + 3, "hash": true }));
    }
    let c = id(&mut h, json!({ "argv": argv, "cwd": r, "pathArgs": path_args }));
    // The facts hashed every pin. Change the LAST one, which the check reaches only after hashing the rest.
    std::fs::write(pins.last().unwrap(), b"changed after the facts").unwrap();
    let (code, message) =
        h.call("pipe", json!({ "ids": [a, b, c] })).expect_err("the pipe started a stage whose pin changed");
    assert_eq!(code, "PinChanged", "the pipe did not answer the changed pin: {code}: {message}");
    // ANTI-VACUITY: the move must have run before the failing stage answered. If it did not, the refusal below would
    // be the held-name link still being there, and the row would measure nothing.
    assert!(r.join("y").exists(), "stage 2's `mv .env y` did not run before the pipe failed: {code}: {message}");
    assert!(!r.join(".env").exists(), "the held-name link is still there after stage 2: {code}: {message}");
    let (f, out, err) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", None);
    assert!(out.trim() == "CODE=1", "the read after the failed pipe was not refused: {out} {err}");
    assert!(err.contains("Permission denied") && !err.contains("TEMPLATE-VALUE"), "{err}");
    assert!(
        f["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
        "the read after the failed pipe does not report the template: {f}"
    );
    h.close();
}

/// Pipe row (files-host): held wins across the stages when the stage that MOVES the link is also the one that shows
/// both names, and nothing outside the pipe re-holds the inode afterwards. Stage 1 holds it (no list); stage 2 shows
/// both and renames the held-name link away; the read after the pipe is refused by the session's memory, and the
/// template is listed. A per-stage fold would have let stage 2's show forget what stage 1 held, and the read would
/// answer the template — the reason the stages' recalls are folded after the loop, not applied as each starts.
#[cfg(target_os = "linux")]
#[test]
fn a_pipe_of_no_shows_then_a_move_showing_both_keeps_the_template_held() {
    let (_d, r) = linked_template();
    let Some(mut h) = configured(&[&r]) else { return };
    let both = json!([entry("s1", "show", r.join(".env")), entry("s2", "show", r.join(".env.example"))]);
    let id = |h: &mut Host, args: Value| h.ok("spawn", args)["id"].as_str().unwrap().to_string();
    let a = id(&mut h, json!({ "argv": ["sh", "-c", "printf A"], "cwd": r }));
    let b = id(&mut h, json!({ "argv": ["sh", "-c", "mv .env y"], "cwd": r, "hideList": both }));
    h.ok("pipe", json!({ "ids": [a.clone(), b.clone()] }));
    h.done(&b);
    h.done(&a);
    assert!(r.join("y").symlink_metadata().is_ok(), "stage 2 did not move the link");
    assert!(r.join(".env").symlink_metadata().is_err(), "the held-name link is still there after stage 2");
    let (f, out, err) = shell(&mut h, &r, "cat .env.example; echo CODE=$?", None);
    assert!(out.trim() == "CODE=1", "the read after the pipe was not refused: {out} {err}");
    assert!(err.contains("Permission denied") && !err.contains("TEMPLATE-VALUE"), "{err}");
    assert!(
        f["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
        "the read after the pipe does not report the template: {f}"
    );
    h.close();
}

/// The order that forgot before 5d4c495: stage 1 shows none and stage 2 shows both names. Held wins, so the move and
/// the read after it are refused exactly as above — a later stage's `show` releases nothing another stage held.
#[cfg(target_os = "linux")]
#[test]
fn a_pipe_of_no_shows_then_both_shown_keeps_the_template_held() {
    let Some((r, f, out, err)) = pipe_then_move_then_read(false, true) else { return };
    assert!(out.trim() == "CODE=1", "the read after the pipe's move was not refused: {out} {err}");
    assert!(err.contains("Permission denied") && !err.contains("TEMPLATE-VALUE"), "{err}");
    assert!(
        f["hiddenSecrets"].as_array().unwrap().contains(&json!(r.join(".env.example"))),
        "the read after the pipe does not report the template: {f}"
    );
}
