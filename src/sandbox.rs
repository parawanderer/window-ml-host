//! sandbox.rs — the OS sandbox each call runs under: a Seatbelt profile generated per call on macOS (`sandbox-exec`),
//! bubblewrap on Linux. Writes are confined to the workspace roots and the call's own temp directory, the network is
//! denied, credential stores are unreadable, and the files in a root that would run code later (`.git/hooks`,
//! `.git/config`, shell rc files, editor and agent config) are not writable.
//!
//! On by default and FAILS CLOSED: when the sandbox is not available a call reports `sandboxed: false` and the worker
//! asks; when a sandboxed call's sandbox fails to start, the call fails. Nothing here ever falls back to running a
//! program unsandboxed. The base Seatbelt profile follows Anthropic's `sandbox-runtime` (Apache-2.0), which SHELL.md
//! names as the reference.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::hide_list::{self, Effect, Entry};

/// Which sandbox this platform uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Seatbelt,
    Bwrap,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Seatbelt => "seatbelt",
            Kind::Bwrap => "bwrap",
        }
    }
}

/// Whether the sandbox can run here, found once at start by actually running it.
#[derive(Debug, Clone)]
pub struct Availability {
    pub kind: Option<Kind>,
    /// The sandbox program (`/usr/bin/sandbox-exec`, a `bwrap`), when found.
    pub program: Option<PathBuf>,
    pub available: bool,
    /// Why not, when not.
    pub reason: Option<String>,
    /// Linux only: the Landlock ABI a ruleset can be fully enforced at, when one can. `None` means the
    /// restriction is unavailable (no Landlock, or only a best-effort one), and a call asking for a
    /// bound narrower than the bwrap floor fails `SandboxFailed` rather than running unrestricted.
    pub landlock_abi: Option<i32>,
}

impl Availability {
    /// Whether this platform can hold every bound `plan` names. Seatbelt always can; Linux needs
    /// Landlock for anything narrower than the bwrap floor (and for the name-immutable top level), and for a
    /// credentialed call's proxy, whose forwarder `exec-under` starts.
    pub fn can_hold(&self, plan: &Plan) -> bool {
        match self.kind {
            Some(Kind::Seatbelt) => true,
            Some(Kind::Bwrap) => {
                self.landlock_abi.is_some()
                    || (plan.proxy.is_none() && plan.write == WriteScope::Today && matches!(plan.exec, ExecScope::Any))
            }
            None => false,
        }
    }

    /// Whether a credentialed call can run here at all: an available Seatbelt, or an available bubblewrap with
    /// Landlock (the call's exec is program-only, and `exec-under` starts its forwarder).
    pub fn holds_credentials(&self) -> bool {
        self.available
            && match self.kind {
                Some(Kind::Seatbelt) => true,
                Some(Kind::Bwrap) => self.landlock_abi.is_some(),
                None => false,
            }
    }
}

/// What a call may write. `Roots` and `None` are NARROWER than today's floor (`Today`), never wider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteScope {
    /// The host's default floor for this call: bubblewrap's binds on Linux, the Seatbelt profile on
    /// macOS. What an ABSENT envelope means and what `done` reports then ("today", never "roots").
    Today,
    /// The roots with a NAME-IMMUTABLE top level (no create, remove or rename of any top-level name)
    /// and the protected names kept out of the grants beneath it. Needs Landlock on Linux.
    Roots,
    /// Only the call's temp dir.
    None,
}

/// What a call may exec. Both values are NARROWER than or equal to today's floor (`Any`), never wider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecScope {
    /// Today's floor: any program.
    Any,
    /// Only this set: the resolved program, its `#!` interpreters (and `env`'s target), each hashed path
    /// argument's own chain, and on Linux each ELF's `PT_INTERP`.
    ProgramOnly(Vec<PathBuf>),
}

/// The wire names of the scopes. `done` reports `wire`; `start`/`pipe` accept `parse`, which has no
/// "today": a worker names a bound or sends nothing.
impl WriteScope {
    pub fn wire(self) -> &'static str {
        match self {
            WriteScope::Today => "today",
            WriteScope::Roots => "roots",
            WriteScope::None => "none",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "roots" => Some(WriteScope::Roots),
            "none" => Some(WriteScope::None),
            _ => None,
        }
    }
}

impl ExecScope {
    pub fn wire(&self) -> &'static str {
        match self {
            ExecScope::Any => "any",
            ExecScope::ProgramOnly(_) => "program-only",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "any" => Some(ExecScope::Any),
            "program-only" => Some(ExecScope::ProgramOnly(Vec::new())),
            _ => None,
        }
    }
}

/// The worker's narrowing envelope, as `start`/`pipe` carry it. Both fields travel together; absent
/// means today's floor. The exec set is resolved at launch (`exec_set`), not here. `profile` is never sent by the
/// worker: the host sets it for a credentialed call, whose exec is then always program-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    pub write: WriteScope,
    pub program_only: bool,
    pub profile: Option<&'static str>,
}

impl Envelope {
    pub fn json(self) -> serde_json::Value {
        let mut v = serde_json::json!({ "write": self.write.wire(), "exec": if self.program_only { "program-only" } else { "any" } });
        if let Some(p) = self.profile {
            v["profile"] = serde_json::json!(p);
        }
        v
    }
    /// Today's floor, what an absent envelope means and what `done` reports then (`write: "today"`).
    pub fn today() -> Self {
        Envelope { write: WriteScope::Today, program_only: false, profile: None }
    }
}

const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
const BWRAP_CANDIDATES: &[&str] = &["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"];

/// Finds the platform's sandbox and runs a trivial program under it, with the same kind of arguments a call uses, so
/// "available" means "a call would start".
pub fn probe() -> Availability {
    let unavailable = |kind, program, reason: String| Availability {
        kind,
        program,
        available: false,
        reason: Some(reason),
        landlock_abi: landlock_abi(),
    };
    if cfg!(target_os = "macos") {
        let prog = PathBuf::from(SANDBOX_EXEC);
        if !prog.exists() {
            return unavailable(Some(Kind::Seatbelt), None, format!("{SANDBOX_EXEC} not found"));
        }
        let profile = format!("{}\n(allow process-exec)\n(allow file-read*)\n", base_profile());
        return run_probe(Kind::Seatbelt, prog, &["-p".into(), profile.into(), "/usr/bin/true".into()]);
    }
    if cfg!(target_os = "linux") {
        let Some(prog) = BWRAP_CANDIDATES.iter().map(PathBuf::from).find(|p| p.exists()) else {
            return unavailable(Some(Kind::Bwrap), None, "bwrap not found (install bubblewrap)".into());
        };
        let mut args: Vec<OsString> = bwrap_fixed_args().into_iter().map(OsString::from).collect();
        args.extend(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true"].map(OsString::from));
        return run_probe(Kind::Bwrap, prog, &args);
    }
    unavailable(None, None, "no sandbox on this platform".into())
}

fn run_probe(kind: Kind, prog: PathBuf, args: &[OsString]) -> Availability {
    let landlock_abi = landlock_abi();
    let out = Command::new(&prog).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).output();
    match out {
        Ok(o) if o.status.success() => {
            Availability { kind: Some(kind), program: Some(prog), available: true, reason: None, landlock_abi }
        }
        Ok(o) => Availability {
            kind: Some(kind),
            program: Some(prog),
            available: false,
            reason: Some(format!(
                "{} failed to start a program: {}",
                kind.name(),
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            landlock_abi,
        },
        Err(e) => Availability {
            kind: Some(kind),
            program: Some(prog),
            available: false,
            reason: Some(e.to_string()),
            landlock_abi,
        },
    }
}

/// Linux only: the Landlock ABI `wmlhost landlock-abi` can fully enforce our ruleset at, or `None`
/// (no Landlock, or one that would only enforce best-effort — treated as unavailable). Probed in a
/// child of our own binary because a ruleset cannot be tested without restricting the tester.
fn landlock_abi() -> Option<i32> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let out = Command::new(exe).arg("landlock-abi").stdin(Stdio::null()).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let n: i32 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    (n > 0).then_some(n)
}

/// What one call's sandbox allows, all realpaths.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Writable: the workspace roots.
    pub roots: Vec<PathBuf>,
    /// Writable: the call's own temp directory (its `TMPDIR`).
    pub tmp: PathBuf,
    /// Neither readable nor writable: the session's held output.
    pub hidden: Vec<PathBuf>,
    /// Secret-looking paths the call NAMES (its marked path arguments flagged `secret`): readable despite the
    /// credential denies, because the person approved this exact call with them shown.
    pub allow_read: Vec<PathBuf>,
    /// The home directory, for the credential stores under it (Linux masks them by path).
    pub home: Option<PathBuf>,
    /// The call may outlive the host (its owner-loss policy is "orphan"). Otherwise bubblewrap's `--die-with-parent`
    /// has the kernel end it with the host, however the host ended; the warden covers the rest (src/owners.rs).
    pub outlives_host: bool,
    /// What the call may write. `Roots` is today's floor; `None` is tmp alone.
    pub write: WriteScope,
    /// What the call may exec. `Any` is today's floor; `ProgramOnly` carries the resolved set.
    pub exec: ExecScope,
    /// A credentialed call's proxy port (src/proxy.rs): the one outbound address, `localhost:<port>`, plus certificate
    /// checks. `None` is no network at all.
    pub proxy: Option<u16>,
    /// Linux: the unix socket the proxy listens on. Its directory is bound into the sandbox, and `exec-under`'s
    /// forwarder carries `127.0.0.1:<proxy>` to it.
    pub proxy_socket: Option<PathBuf>,
}

/// The command that runs `program` with `args` under the sandbox in `cwd`. `program` is a realpath.
pub fn wrap(
    av: &Availability,
    plan: &Plan,
    program: &Path,
    args: &[String],
    cwd: &Path,
) -> Option<(PathBuf, Vec<OsString>)> {
    wrap_with(av, plan, &Hides::default(), program, args, cwd)
}

/// [`wrap`] with the person's hiding rules for the call, as [`resolve_hides`] resolved them at spawn.
pub fn wrap_with(
    av: &Availability,
    plan: &Plan,
    hides: &Hides,
    program: &Path,
    args: &[String],
    cwd: &Path,
) -> Option<(PathBuf, Vec<OsString>)> {
    let sandbox = av.program.clone()?;
    match av.kind? {
        Kind::Seatbelt => {
            let mut a: Vec<OsString> = vec!["-p".into(), seatbelt_profile_with(plan, hides).into(), program.into()];
            a.extend(args.iter().map(OsString::from));
            Some((sandbox, a))
        }
        Kind::Bwrap => {
            let mut a: Vec<OsString> = bwrap_args_with(plan, cwd, hides);
            a.push("--".into());
            // An envelope narrower than today's floor rides an `exec-under` shim inside bwrap, which
            // applies the Landlock ruleset the host computed. An ABSENT envelope is today's floor and
            // gets plain bwrap (the documented gap stays). Without Landlock a narrow plan is refused
            // (`can_hold`), never run wide.
            let narrow =
                plan.write != WriteScope::Today || !matches!(plan.exec, ExecScope::Any) || plan.proxy.is_some();
            if narrow {
                let abi = av.landlock_abi?;
                let exe = std::env::current_exe().ok()?;
                let rules = landlock_rules(plan, abi);
                let json = serde_json::to_string(&rules).ok()?;
                a.push(exe.into());
                a.push("exec-under".into());
                a.push(json.into());
                a.push("--".into());
            }
            a.push(program.into());
            a.extend(args.iter().map(OsString::from));
            Some((sandbox, a))
        }
    }
}

/// Top-level names in a root that are never writable: they run code later. Under `write: "roots"` the
/// whole top level is name-immutable anyway; these are also the names bubblewrap re-binds read-only,
/// and the ones the Landlock enumeration refuses to grant beneath `.git`.
pub(crate) const PROTECTED_TOP: &[&str] = &[
    ".gitmodules",
    ".vscode",
    ".idea",
    ".claude",
    ".mcp.json",
    ".envrc",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zprofile",
    ".profile",
    ".gitconfig",
    ".ripgreprc",
];

/// Names under `.git` that are never writable.
pub(crate) const PROTECTED_GIT: &[&str] = &["hooks", "config"];

/// Every protected name of a root, relative to it: `PROTECTED_GIT` under `.git`, then `PROTECTED_TOP`. Public so the
/// integration tests enumerate the same list the sandbox binds.
pub fn protected_rels() -> impl Iterator<Item = String> {
    PROTECTED_GIT.iter().map(|n| format!(".git/{n}")).chain(PROTECTED_TOP.iter().map(|n| n.to_string()))
}

/// What `wmlhost exec-under` enforces. The host computes this; the shim only applies it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LandlockRules {
    /// The ABI to build the ruleset at (from `hello.sandbox.landlockAbi`).
    pub abi: i32,
    /// EXECUTE grants. Empty means do not handle EXECUTE at all (`exec: "any"`).
    pub exec: Vec<PathBuf>,
    /// Edit-only grants (`WriteFile`/`Truncate`): a name-immutable top level. No create, remove or
    /// rename of any name under these paths.
    pub write_edit: Vec<PathBuf>,
    /// File-level write grants (create/remove/truncate a file inside; never a directory or symlink).
    pub write_files: Vec<PathBuf>,
    /// Full write grants (a tree that may take new directories). Directories only.
    pub write_trees: Vec<PathBuf>,
    /// A credentialed call's forwarder, started before the ruleset applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward: Option<Forward>,
}

/// What `wmlhost forward` carries: the sandbox's `127.0.0.1:<port>` to the host's proxy on `socket`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Forward {
    pub port: u16,
    pub socket: PathBuf,
}

/// The Landlock ruleset for one call.
///
/// `write: Roots` is the name-immutable shape: `WriteFile`/`Truncate` on each root (so an existing
/// top-level file stays editable and `touch inside` / `mkdir .vscode` / `rm x` / `ln -s` / `mv` at the
/// top level do not), file-level ops on each `.git` (so `git add` can create `.git/index`), full write
/// on each existing non-protected top-level DIRECTORY and each existing non-protected child of `.git`,
/// and full write on tmp. `write: Today` is the bwrap floor approximated under Landlock (used only when
/// the exec scope alone is narrowed): full write on the roots and tmp, gap included. `write: None` is
/// tmp alone. The exec list is the set for `program-only`, empty for `any`.
pub fn landlock_rules(plan: &Plan, abi: i32) -> LandlockRules {
    let exec = match &plan.exec {
        ExecScope::Any => vec![],
        ExecScope::ProgramOnly(s) => s.clone(),
    };
    let mut write_edit = Vec::new();
    let mut write_files = Vec::new();
    let mut write_trees = vec![plan.tmp.clone()];
    match plan.write {
        WriteScope::Today => {
            for root in &plan.roots {
                write_trees.push(root.clone());
            }
        }
        WriteScope::Roots => {
            for root in &plan.roots {
                write_edit.push(root.clone());
                if let Ok(rd) = std::fs::read_dir(root) {
                    for ent in rd.flatten() {
                        let name = ent.file_name().to_string_lossy().into_owned();
                        if PROTECTED_TOP.contains(&name.as_str()) {
                            continue;
                        }
                        // Symlinks are never granted: a dangling one breaks the ruleset, a live one
                        // grants write on a path the enumeration never judged.
                        if ent.file_type().is_ok_and(|t| t.is_symlink()) {
                            continue;
                        }
                        if name == ".git" {
                            write_files.push(ent.path());
                            // one level down: full write on each existing DIRECTORY except
                            // hooks/config, so `git add` works and absent `.git/hooks` cannot be
                            // created. Files need no extra grant: `.git`'s file-level ops cover them.
                            if let Ok(gd) = std::fs::read_dir(ent.path()) {
                                for g in gd.flatten() {
                                    let gn = g.file_name().to_string_lossy().into_owned();
                                    if PROTECTED_GIT.contains(&gn.as_str()) {
                                        continue;
                                    }
                                    if g.file_type().is_ok_and(|t| t.is_dir()) {
                                        write_trees.push(g.path());
                                    }
                                }
                            }
                            continue;
                        }
                        // Only directories: a file child is already covered by the root's edit grant,
                        // and a full-write rule on a file is a hard Landlock error.
                        if ent.file_type().is_ok_and(|t| t.is_dir()) {
                            write_trees.push(ent.path());
                        }
                    }
                }
            }
        }
        WriteScope::None => {}
    }
    let forward = match (plan.proxy, &plan.proxy_socket) {
        (Some(port), Some(socket)) => Some(Forward { port, socket: socket.clone() }),
        _ => None,
    };
    LandlockRules { abi, exec, write_edit, write_files, write_trees, forward }
}

/// The exec set of one call: `program` plus its `#!` chain (including `env`'s target, resolved
/// against `path`), each hashed path argument's own chain defensively, and on Linux each ELF's
/// `PT_INTERP` (the kernel checks EXECUTE on the dynamic linker too). Fails closed: an unresolvable
/// target is an error, never a silent omission.
pub fn exec_set(program: &Path, hashed_paths: &[PathBuf], path: Option<&str>) -> Result<Vec<PathBuf>, String> {
    let mut out: Vec<PathBuf> = Vec::new();
    push_unique(&mut out, program.to_path_buf());
    let mut stack: Vec<(PathBuf, usize)> = vec![(program.to_path_buf(), 0)];
    for h in hashed_paths {
        stack.push((h.clone(), 0));
    }
    while let Some((file, depth)) = stack.pop() {
        if depth >= 4 {
            continue;
        }
        for v in shell_variants(&file) {
            push_unique(&mut out, v);
        }
        if let Some((interp, rest)) = shebang(&file) {
            let mut targets = vec![interp.clone()];
            // `#!/usr/bin/env foo` runs `env`, which execs `foo`.
            if interp.ends_with("/env") || interp == Path::new("env") {
                let Some(name) = rest.iter().find(|t| !t.starts_with('-')) else {
                    return Err(format!("{}: #! env with no program", file.display()));
                };
                let resolved = if name.contains('/') {
                    let p = PathBuf::from(name);
                    std::fs::canonicalize(&p).unwrap_or(p)
                } else {
                    which(name, path).ok_or_else(|| format!("{}: #! env cannot resolve {name}", file.display()))?
                };
                targets.push(resolved);
            }
            for t in targets {
                push_unique(&mut out, t.clone());
                stack.push((t, depth + 1));
            }
        }
        if let Some(i) = crate::elf::pt_interp(&file) {
            push_unique(&mut out, i);
        }
    }
    Ok(out)
}

/// macOS runs `/bin/sh` by exec'ing a "variant" (`bash` or `dash`, same directory). Without them in
/// the set, `sh` itself cannot start under `exec: "program-only"` — the literal allow on `/bin/sh`
/// does not cover the variant the kernel actually execs. Anything else stays out of the set.
#[cfg(target_os = "macos")]
fn shell_variants(p: &Path) -> Vec<PathBuf> {
    let Some(name) = p.file_name().and_then(|s| s.to_str()) else { return vec![] };
    if name != "sh" {
        return vec![];
    }
    let dir = p.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/bin"));
    ["bash", "dash"]
        .iter()
        .filter_map(|v| {
            let c = dir.join(v);
            c.exists().then(|| std::fs::canonicalize(&c).unwrap_or(c))
        })
        .collect()
}

#[cfg(not(target_os = "macos"))]
fn shell_variants(_p: &Path) -> Vec<PathBuf> {
    vec![]
}

fn push_unique(out: &mut Vec<PathBuf>, p: PathBuf) {
    let p = std::fs::canonicalize(&p).unwrap_or(p);
    if !out.contains(&p) {
        out.push(p);
    }
}

/// The `#!` line's interpreter and its remaining tokens, when `file` is a script.
fn shebang(file: &Path) -> Option<(PathBuf, Vec<String>)> {
    use std::io::Read;
    let mut f = std::fs::File::open(file).ok()?;
    let mut head = [0u8; 256];
    let n = f.read(&mut head).ok()?;
    let line = String::from_utf8_lossy(&head[..n]);
    let line = line.split('\n').next()?;
    let rest = line.strip_prefix("#!")?.trim();
    let mut parts = rest.split_whitespace();
    let interp = parts.next()?;
    let args: Vec<String> = parts.map(|s| s.to_string()).collect();
    Some((PathBuf::from(interp), args))
}

fn which(name: &str, path: Option<&str>) -> Option<PathBuf> {
    let path = path?;
    for dir in path.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return Some(std::fs::canonicalize(&candidate).unwrap_or(candidate));
        }
    }
    None
}

// --- Seatbelt (macOS) ---

/// Everything a profile allows before the filesystem and network rules: process, IPC, the mach services and sysctls
/// ordinary command-line programs need. From `sandbox-runtime`'s profile, minus its PTY, Apple Events and proxy parts.
fn base_profile() -> String {
    let lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec)",
        "(allow process-fork)",
        "(allow process-info* (target same-sandbox))",
        "(allow signal (target same-sandbox))",
        "(allow mach-priv-task-port (target same-sandbox))",
        "(allow user-preference-read)",
        "(allow mach-lookup",
        "  (global-name \"com.apple.audio.systemsoundserver\")",
        "  (global-name \"com.apple.distributed_notifications@Uv3\")",
        "  (global-name \"com.apple.FontObjectsServer\")",
        "  (global-name \"com.apple.fonts\")",
        "  (global-name \"com.apple.logd\")",
        "  (global-name \"com.apple.lsd.mapdb\")",
        "  (global-name \"com.apple.PowerManagement.control\")",
        "  (global-name \"com.apple.system.logger\")",
        "  (global-name \"com.apple.system.notification_center\")",
        "  (global-name \"com.apple.system.opendirectoryd.libinfo\")",
        "  (global-name \"com.apple.system.opendirectoryd.membership\")",
        "  (global-name \"com.apple.bsd.dirhelper\")",
        "  (global-name \"com.apple.securityd.xpc\")",
        "  (global-name \"com.apple.coreservices.launchservicesd\"))",
        "(allow ipc-posix-shm)",
        "(allow ipc-posix-sem)",
        "(allow iokit-open (iokit-registry-entry-class \"IOSurfaceRootUserClient\") (iokit-registry-entry-class \"RootDomainUserClient\") (iokit-user-client-class \"IOSurfaceSendRight\"))",
        "(allow iokit-get-properties)",
        "(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))",
        "(allow sysctl-read)",
        "(allow distributed-notification-post)",
        "(allow file-ioctl (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/dtracehelper\"))",
    ];
    lines.join("\n")
}

/// Path segments under which nothing is readable: credential stores. Matched anywhere in a path, so a copy or a moved
/// home is covered the same way. A segment is `[^/]*`-free text, matched case-insensitively.
const DENY_READ_DIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".password-store",
    "Library/Keychains",
    ".config/gh",
    ".config/gcloud",
    ".kube",
    ".docker",
];

/// File names that are never readable: credential files outside a credential directory. `.env` with them, as the
/// facts flag it (`facts::looks_secret`): a dotenv loader reads it without the call naming it.
const DENY_READ_FILES: &[&str] = &[".netrc", ".git-credentials", ".pgpass", ".env"];

/// Prefixes of file names that are never readable: `.env.local`, `.env.production`, … (`.envrc` is not one).
const DENY_READ_PREFIXES: &[&str] = &[".env."];

/// The dotenv names that stay readable: committed templates a model reads usefully, which hold no secret by convention
/// (a real one in them is not protected, docs/SANDBOX.md). Exact names, case-insensitive.
pub const DOTENV_TEMPLATES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

/// Whether a file name (lowercased) is one the sandbox holds unreadable by name: `.env`, `.env.*` but a template,
/// `.netrc`, `.git-credentials` or `.pgpass`.
fn is_dotenv_name(name: &str) -> bool {
    (DENY_READ_FILES.contains(&name) || DENY_READ_PREFIXES.iter().any(|p| name.starts_with(p)))
        && !DOTENV_TEMPLATES.contains(&name)
}

/// The files at the TOP of each root that the sandbox holds unreadable (`.env`, `.env.*` but the templates, `.netrc`,
/// `.git-credentials`, `.pgpass`, and a hardlink at a root's top to one of them, which is the same inode under another
/// name), minus the ones the call names: what a call's facts report as `hiddenSecrets`, and what Linux masks. macOS
/// denies the same names at any depth, and these paths besides; Linux masks only these, since Landlock cannot deny one
/// file inside a granted tree (docs/SANDBOX.md). A symlink at a root's top with a held name is listed, and the regular
/// file it resolves to is held with it (Linux masks the target, since a bind lands there; a dangling link, or one to
/// anything but a regular file, is neither). A hardlink deeper than a root's top is not seen (the gap).
pub fn root_top_secrets(roots: &[PathBuf], allow_read: &[PathBuf]) -> Vec<PathBuf> {
    root_top_secrets_with(roots, allow_read, &Earlier::new())
}

/// The files at a root's top that a session held in an earlier call, by (device, inode): [`Hides::earlier`].
pub type Earlier = std::collections::BTreeSet<(u64, u64)>;

/// [`root_top_secrets`], with a root-top file whose inode the session held earlier ([`Earlier`]) held whatever its name
/// now: on Linux a call can rename or remove the held-name link that reached it (docs/SANDBOX.md).
pub fn root_top_secrets_with(roots: &[PathBuf], allow_read: &[PathBuf], earlier: &Earlier) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> =
        root_top_groups_with(roots, allow_read, earlier).into_iter().flatten().map(|m| m.path).collect();
    out.sort();
    out.dedup();
    out
}

/// One name of a file [`root_top_secrets`] holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The path, in its root's spelling.
    pub path: PathBuf,
    /// Whether the name itself is held (a dotenv or credential name), not only the file it reaches.
    pub held_name: bool,
    /// Whether the session held this file in an earlier call ([`Earlier`]).
    pub earlier: bool,
}

/// [`root_top_secrets`] by FILE: each group is every root-top name of one held file (a held-name symlink, its target,
/// and the hardlinks sharing its inode), sorted. A `show` releases a group whole or not at all ([`resolve_hides`]): a
/// template released while a held name still reaches it would be read through that name.
pub fn root_top_groups(roots: &[PathBuf], allow_read: &[PathBuf]) -> Vec<Vec<Member>> {
    root_top_groups_with(roots, allow_read, &Earlier::new())
}

/// [`root_top_groups`], with each root-top regular file whose inode is in `earlier` held under whatever name it has
/// now, a member marked [`Member::earlier`].
pub fn root_top_groups_with(roots: &[PathBuf], allow_read: &[PathBuf], earlier: &Earlier) -> Vec<Vec<Member>> {
    use std::os::unix::fs::MetadataExt;
    // A target inside a root is reported in that root's spelling (`/var` and not `/private/var` on macOS), so it is
    // one path with the root's other entries and with what the call names, whichever root the link is in.
    let reals: Vec<(PathBuf, PathBuf)> =
        roots.iter().map(|r| (r.clone(), std::fs::canonicalize(r).unwrap_or_else(|_| r.clone()))).collect();
    let spelled =
        |t: PathBuf| reals.iter().find_map(|(r, real)| t.strip_prefix(real).ok().map(|rel| r.join(rel))).unwrap_or(t);
    let held_name = |p: &Path| p.file_name().is_some_and(|n| is_dotenv_name(&n.to_string_lossy().to_lowercase()));
    // (member, dev, ino): `named` hold their inode, `linked` (a plain-name hardlink) only join one that is held.
    let (mut named, mut linked) = (vec![], vec![]);
    for r in roots {
        let Ok(rd) = std::fs::read_dir(r) else { continue };
        for e in rd.flatten() {
            // `DirEntry::metadata` does not follow a symlink, so a link is not a file here.
            let Ok(md) = e.metadata() else { continue };
            let path = e.path();
            if allow_read.contains(&path) {
                continue;
            }
            if md.file_type().is_symlink() && held_name(&path) {
                // What a loader opening the link reads is its target: hold that file too, wherever it is.
                let Ok(t) = std::fs::canonicalize(&path).map(spelled) else { continue };
                let Ok(tm) = std::fs::metadata(&t) else { continue };
                // `/proc` and `/dev` are the call's own inside the sandbox (a fresh procfs and device tree), so a link
                // there reads the call's own state, and a mask of the host's path would fail the spawn.
                let own = t.starts_with("/proc") || t.starts_with("/dev");
                if tm.is_file() && !own && !allow_read.contains(&t) {
                    let was = earlier.contains(&(tm.dev(), tm.ino()));
                    named.push((Member { path, held_name: true, earlier: was }, tm.dev(), tm.ino()));
                    named.push((Member { held_name: held_name(&t), path: t, earlier: was }, tm.dev(), tm.ino()));
                }
                continue;
            }
            if !md.is_file() {
                continue;
            }
            let was = earlier.contains(&(md.dev(), md.ino()));
            if held_name(&path) || was {
                // A file the session held earlier holds its inode under any name: the held-name link that reached it
                // may have been renamed or removed since.
                named.push((Member { held_name: held_name(&path), path, earlier: was }, md.dev(), md.ino()));
            } else if md.nlink() > 1 {
                linked.push((Member { path, held_name: false, earlier: false }, md.dev(), md.ino()));
            }
        }
    }
    let mut files: Vec<(u64, u64)> = named.iter().map(|n| (n.1, n.2)).collect();
    files.sort();
    files.dedup();
    files
        .into_iter()
        .map(|f| {
            let mut g: Vec<Member> =
                named.iter().chain(&linked).filter(|m| (m.1, m.2) == f).map(|m| m.0.clone()).collect();
            g.sort_by(|a, b| a.path.cmp(&b.path).then(b.held_name.cmp(&a.held_name)));
            // One path is one member: a target listed under its own held name too keeps the held flag.
            g.dedup_by(|b, a| a.path == b.path);
            g
        })
        .collect()
}

/// The most paths the `hide` entries of one call may match in all: past it a spawn fails, never masking some and
/// leaving the rest readable (Linux masks each one by path).
pub const HIDE_MATCHES_MAX: usize = 256;
/// The most directory entries the walk for one `hide` looks at.
pub const HIDE_WALK_CAP: usize = 100_000;

/// The person's hiding rules for one call (window-ml's POLICIES.md, "Hiding files"; PROTOCOL.md, "The hide list"), as
/// [`resolve_hides`] found them against the tree when the call was spawned.
#[derive(Debug, Clone, Default)]
pub struct Hides {
    /// The entries, `/files` mapped, in ASCENDING precedence: macOS's rules, by pattern.
    pub list: Vec<Entry>,
    /// Each existing path a `hide` decides, as spelled: what the facts list in `hiddenSecrets`.
    pub held: Vec<PathBuf>,
    /// What Linux masks: each held path, a symlink's regular file or directory in its place.
    pub masks: Vec<PathBuf>,
    /// The realpath of a held path where it differs from the path (a symlink, or a path through a symlinked
    /// directory). Seatbelt matches the real path, so macOS denies these by name besides the patterns.
    pub targets: Vec<PathBuf>,
    /// The default holds at a root's top ([`root_top_secrets`]) that a `show` released: neither denied nor masked. A
    /// group ([`root_top_groups`]) is released whole, when the list decides each of its held members a `show`.
    pub shown: Vec<PathBuf>,
    /// The shows that decide a member of a group the list does not release: what the call's answers report as
    /// `unappliedShows`, since the file stays held.
    pub unapplied: Vec<Unapplied>,
    /// The root-top files the session held in its earlier calls ([`Earlier`]): held in this one too.
    pub earlier: Earlier,
}

/// A `show` that decided a member of a held group but could not release it (PROTOCOL.md, "The hide list").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unapplied {
    /// The show entry's id.
    pub id: String,
    /// A member that still holds the file: a held name no `show` decides, or one a `hide` decides.
    pub link: PathBuf,
    /// That `hide`'s id; `None` for a held name's default hold.
    pub held_by: Option<String>,
    /// The member holds the file because the session held it in an earlier call and no held name reaches it now.
    pub held_earlier: bool,
}

impl Hides {
    /// `unapplied` as the protocol spells it: `[{ id, link, heldBy? }]`.
    pub fn unapplied_json(&self) -> serde_json::Value {
        self.unapplied
            .iter()
            .map(|u| {
                let mut v = serde_json::json!({ "id": u.id, "link": u.link });
                if let Some(h) = &u.held_by {
                    v["heldBy"] = serde_json::json!(h);
                }
                if u.held_earlier {
                    v["heldEarlier"] = serde_json::json!(true);
                }
                v
            })
            .collect()
    }
}

/// Resolves `list` (ascending precedence) for one call against the tree now. Each `hide` is walked
/// ([`hide_list::walk`]); a path it matches counts only when the list decides it as a hide ([`hide_list::decide`]) and
/// the call does not name it (`named`, which the worker asked about). With `strict` (Linux, which can hold only what it
/// finds) more than [`HIDE_MATCHES_MAX`] paths, or a walk that stopped early, is `Err((id, message))` naming the entry;
/// without it (macOS, whose rules match by pattern whatever the walk saw) the walk only informs the facts.
pub fn resolve_hides(
    list: Vec<Entry>,
    roots: &[PathBuf],
    named: &[PathBuf],
    strict: bool,
) -> Result<Hides, (String, String)> {
    resolve_hides_with(list, roots, named, strict, &Earlier::new())
}

/// [`resolve_hides`] in a session that held `earlier` in its earlier calls. A group no held name reaches, whose file the
/// session held earlier, is not released by any `show`: the call that removed or renamed the link would otherwise have
/// widened the next call's access. Each such `show` is reported with `heldEarlier`.
pub fn resolve_hides_with(
    list: Vec<Entry>,
    roots: &[PathBuf],
    named: &[PathBuf],
    strict: bool,
    earlier: &Earlier,
) -> Result<Hides, (String, String)> {
    let mut h = Hides { earlier: earlier.clone(), ..Hides::default() };
    for e in list.iter().filter(|e| e.effect == Effect::Hide) {
        let (found, stopped) = hide_list::walk(&e.pattern, HIDE_MATCHES_MAX + 1, HIDE_WALK_CAP);
        for m in found {
            let decided = hide_list::decide(&list, &m.to_string_lossy()).is_some_and(|d| d.effect == Effect::Hide);
            if !decided || named.contains(&m) || h.held.contains(&m) {
                continue;
            }
            let real = std::fs::canonicalize(&m).ok();
            let own = |p: &Path| p.starts_with("/proc") || p.starts_with("/dev");
            match std::fs::symlink_metadata(&m) {
                Ok(md) if md.file_type().is_symlink() => {
                    // What opening the link reaches is its target: hold that too, wherever it is.
                    if let Some(t) =
                        real.as_ref().filter(|t| !own(t) && t.metadata().is_ok_and(|x| x.is_file() || x.is_dir()))
                    {
                        h.masks.push(t.clone());
                    }
                }
                Ok(md) if md.is_file() || md.is_dir() => h.masks.push(m.clone()),
                _ => {}
            }
            if let Some(t) = real.filter(|t| *t != m && !own(t)) {
                h.targets.push(t);
            }
            h.held.push(m);
        }
        if strict && h.held.len() > HIDE_MATCHES_MAX {
            return Err((
                e.id.clone(),
                format!(
                    "the hiding rule {:?} and those before it match more than {HIDE_MATCHES_MAX} paths, more than this sandbox masks one by one: narrow it",
                    e.id
                ),
            ));
        }
        if strict && stopped {
            return Err((
                e.id.clone(),
                format!("the hiding rule {:?} names more of the tree than one spawn looks through: narrow it", e.id),
            ));
        }
    }
    // A group is released only when every held member (a held name, or one a `hide` decides) is decided `show`; the
    // other members go with them. Otherwise each `show` that decided a member is reported against each member still
    // holding the file, and the group stays held.
    for g in root_top_groups_with(roots, named, earlier) {
        let decided: Vec<Option<&Entry>> =
            g.iter().map(|m| hide_list::decide(&list, &m.path.to_string_lossy())).collect();
        let shows: Vec<&str> =
            decided.iter().flatten().filter(|e| e.effect == Effect::Show).map(|e| e.id.as_str()).collect();
        if shows.is_empty() {
            continue;
        }
        // No held name reaches the file, yet the session held it earlier: its link was renamed or removed.
        let unreached = !g.iter().any(|m| m.held_name);
        let holding: Vec<(&Member, Option<&Entry>, bool)> = g
            .iter()
            .zip(&decided)
            .filter_map(|(m, d)| {
                let hide = d.filter(|e| e.effect == Effect::Hide);
                let by_earlier = hide.is_none() && unreached && m.earlier;
                let holds = hide.is_some() || by_earlier || (d.is_none() && m.held_name);
                holds.then_some((m, hide, by_earlier))
            })
            .collect();
        if holding.is_empty() {
            h.shown.extend(g.into_iter().map(|m| m.path));
            continue;
        }
        for id in shows {
            for (m, d, by_earlier) in &holding {
                let u = Unapplied {
                    id: id.to_string(),
                    link: m.path.clone(),
                    held_by: d.map(|e| e.id.clone()),
                    held_earlier: *by_earlier,
                };
                if !h.unapplied.contains(&u) {
                    h.unapplied.push(u);
                }
            }
        }
    }
    h.list = list;
    for v in [&mut h.held, &mut h.masks, &mut h.targets, &mut h.shown] {
        v.sort();
        v.dedup();
    }
    Ok(h)
}

/// Regexes (POSIX ERE, case-insensitive by construction) for paths in a root that, written, run code later: every
/// protected name ([`protected_rels`]), the same list bubblewrap re-binds on Linux, so the two OSes hold the same names.
/// Matched anywhere in a path and as a whole subtree (`(/|$)`), so renaming a parent cannot carry one out from under its
/// rule and a directory's contents are held with it (`.claude/` whole, as Linux binds it).
fn deny_write_regexes() -> Vec<String> {
    protected_rels().map(|r| format!("/{}(/|$)", ci(&r))).collect()
}

/// A regex fragment matching `s` literally and case-insensitively (macOS filesystems are case-insensitive, and
/// Seatbelt's regexes are not).
fn ci(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphabetic() {
            out.push('[');
            out.push(c.to_ascii_lowercase());
            out.push(c.to_ascii_uppercase());
            out.push(']');
        } else if "\\.^$|()[]{}*+?".contains(c) {
            out.push('\\');
            out.push(c);
        } else {
            out.push(c);
        }
    }
    out
}

/// An SBPL string literal.
fn lit(p: &Path) -> String {
    let s = p.to_string_lossy();
    let mut out = String::from("\"");
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// An SBPL regex filter, `(regex "…")`, its pattern as an escaped string literal.
fn re(r: &str) -> String {
    format!("(regex {})", lit(Path::new(r)))
}

/// The profile for one call. Later rules win in SBPL, which the order below relies on.
pub fn seatbelt_profile(plan: &Plan) -> String {
    seatbelt_profile_with(plan, &Hides::default())
}

/// [`seatbelt_profile`] with the person's hiding rules. They come after the dotenv templates are reopened, in the
/// list's order (so the entry with the most precedence is the last rule), and before what no `show` may release is
/// denied again: a credential directory, the held output, a root's top secret that no `show` decided, and on the write
/// side every protected name. A `show`'s write is allowed only inside the roots. What the call names is allowed last.
pub fn seatbelt_profile_with(plan: &Plan, hides: &Hides) -> String {
    let mut p = vec![base_profile()];
    if let Some(port) = plan.proxy {
        // A credentialed call (src/credential.rs): its own proxy's port on localhost and nothing else, not even the
        // resolver's socket (the proxy resolves the listed name); certificates are still checked in the child.
        p.push("; network: the call's proxy alone, and certificate checks".into());
        p.push(format!("(allow network-outbound (remote ip \"localhost:{port}\"))"));
        p.push("(allow mach-lookup (global-name \"com.apple.trustd.agent\"))".into());
    } else {
        p.push("; network: nothing (deny default covers network*)".into());
    }
    p.push("; reads: everywhere, except credential stores, unless the call names one".into());
    p.push("(allow file-read*)".into());
    let dirs: Vec<String> = DENY_READ_DIRS.iter().map(|d| re(&format!("/{}(/|$)", ci(d)))).collect();
    let mut held: Vec<String> = plan.hidden.iter().map(|h| format!("(subpath {})", lit(h))).collect();
    // A root's top hardlink to a dotenv file, by inode: no name rule sees it.
    let unheld: Vec<PathBuf> = plan.allow_read.iter().chain(&hides.shown).cloned().collect();
    held.extend(
        root_top_secrets_with(&plan.roots, &unheld, &hides.earlier).iter().map(|h| format!("(literal {})", lit(h))),
    );
    let mut deny_read = dirs.clone();
    deny_read.extend(DENY_READ_FILES.iter().map(|f| re(&format!("/{}$", ci(f)))));
    deny_read.extend(DENY_READ_PREFIXES.iter().map(|f| re(&format!("/{}[^/]*$", ci(f)))));
    deny_read.extend(held.iter().cloned());
    p.push(format!("(deny file-read* {})", deny_read.join(" ")));
    // The dotenv templates reopened, then what a template's name must not reopen denied again: a credential directory,
    // the hidden paths, and a hardlink (a template can be one).
    let templates: Vec<String> = DOTENV_TEMPLATES.iter().map(|f| re(&format!("/{}$", ci(f)))).collect();
    p.push(format!("(allow file-read* {})", templates.join(" ")));
    if !hides.list.is_empty() {
        p.push("; the person's hiding rules, in ascending precedence".into());
        for e in &hides.list {
            let r = re(&e.pattern.sbpl_regex(e.effect));
            p.push(match e.effect {
                Effect::Hide => format!("(deny file-read* {r})"),
                Effect::Show => format!("(allow file-read* {r})"),
            });
        }
        if !hides.targets.is_empty() {
            let t: Vec<String> = hides.targets.iter().map(|t| format!("(subpath {})", lit(t))).collect();
            p.push(format!("(deny file-read* {})", t.join(" ")));
        }
    }
    p.push(format!("(deny file-read* {})", [dirs, held].concat().join(" ")));
    if !plan.allow_read.is_empty() {
        let allow: Vec<String> = plan.allow_read.iter().map(|a| format!("(literal {})", lit(a))).collect();
        p.push(format!("(allow file-read* {})", allow.join(" ")));
    }
    p.push("; writes: the roots and the call's temp dir, never what would run code later".into());
    let mut write: Vec<String> = Vec::new();
    if plan.write != WriteScope::None {
        write.extend(plan.roots.iter().map(|r| format!("(subpath {})", lit(r))));
    }
    write.push(format!("(subpath {})", lit(&plan.tmp)));
    write.extend(
        ["(literal \"/dev/null\")", "(literal \"/dev/stdout\")", "(literal \"/dev/stderr\")"].map(String::from),
    );
    write.push(re("^/dev/fd/"));
    p.push(format!("(allow file-write* {})", write.join(" ")));
    let deny_write: Vec<String> = deny_write_regexes().iter().map(|r| re(r)).collect();
    p.push(format!("(deny file-write* {})", deny_write.join(" ")));
    // A held name (`is_dotenv_name`) and a root-top hardlink to one are never written, renamed or removed: a rename
    // needs no read, so `mv .env notes.txt` in one call would let the next read the value under a name nothing holds.
    let names: Vec<String> = DENY_READ_FILES
        .iter()
        .filter(|f| is_dotenv_name(f))
        .map(|f| re(&format!("/{}$", ci(f))))
        .chain(DENY_READ_PREFIXES.iter().map(|f| re(&format!("/{}[^/]*$", ci(f)))))
        .collect();
    let templates: Vec<String> = DOTENV_TEMPLATES.iter().map(|f| re(&format!("/{}$", ci(f)))).collect();
    let mut held_write = vec![format!(
        "(require-all (require-any {}) (require-not (require-any {})))",
        names.join(" "),
        templates.join(" ")
    )];
    held_write.extend(
        root_top_secrets_with(&plan.roots, &[], &hides.earlier).iter().map(|h| format!("(literal {})", lit(h))),
    );
    p.push(format!("(deny file-write* {})", held_write.join(" ")));
    if !hides.list.is_empty() {
        let roots: Vec<String> = plan.roots.iter().map(|r| format!("(subpath {})", lit(r))).collect();
        for e in &hides.list {
            let r = re(&e.pattern.sbpl_regex(e.effect));
            match e.effect {
                Effect::Hide => p.push(format!("(deny file-write* {r})")),
                Effect::Show if plan.write != WriteScope::None && !roots.is_empty() => {
                    p.push(format!("(allow file-write* (require-all {r} (require-any {})))", roots.join(" ")))
                }
                Effect::Show => {}
            }
        }
        if !hides.targets.is_empty() {
            let t: Vec<String> = hides.targets.iter().map(|t| format!("(subpath {})", lit(t))).collect();
            p.push(format!("(deny file-write* {})", t.join(" ")));
        }
        // A `show` releases a default hold, never a name that runs code later.
        p.push(format!("(deny file-write* {})", deny_write.join(" ")));
        // A `show` whose group stays held releases no write either: a rename needs no read, so moving a linked
        // template to a plain name would let the next command read it.
        let unshown: Vec<String> = root_top_secrets_with(&plan.roots, &hides.shown, &hides.earlier)
            .iter()
            .map(|h| format!("(literal {})", lit(h)))
            .collect();
        if !unshown.is_empty() {
            p.push(format!("(deny file-write* {})", unshown.join(" ")));
        }
    }
    // Renaming `.git` itself is an unlink of that path; with this, a hook cannot be planted by moving the directory.
    p.push(format!("(deny file-write-unlink {})", re(&format!("/{}$", ci(".git")))));
    // Name-immutable top level under `write: "roots"`: the root inode is edit-only (WriteFile/Truncate),
    // so no name directly under a root may be created, removed or renamed. `file-write-create` is
    // checked on the name being made and `file-write-unlink` on the name going away (or the rename's
    // dest), which together are MakeReg|MakeDir|MakeSym|RemoveFile|RemoveDir|Refer withheld. An edit
    // of an existing top-level file and anything below an existing subdirectory still work. The
    // universal, and what it costs a call: docs/SANDBOX.md.
    if plan.write == WriteScope::Roots {
        for r in &plan.roots {
            let top = format!("^{}/[^/]+$", ci(&r.to_string_lossy()));
            p.push(format!("(deny file-write-create {})", re(&top)));
            p.push(format!("(deny file-write-unlink {})", re(&top)));
        }
    }
    if !plan.hidden.is_empty() {
        let hidden: Vec<String> = plan.hidden.iter().map(|h| format!("(subpath {})", lit(h))).collect();
        p.push(format!("(deny file-write* {})", hidden.join(" ")));
    }
    if let ExecScope::ProgramOnly(set) = &plan.exec {
        p.push("; exec: only the program and its interpreters".into());
        p.push("(deny process-exec)".into());
        let lits: Vec<String> = set.iter().map(|s| format!("(literal {})", lit(s))).collect();
        p.push(format!("(allow process-exec {})", lits.join(" ")));
    }
    p.join("\n")
}

// --- bubblewrap (Linux) ---

fn bwrap_fixed_args() -> Vec<&'static str> {
    vec![
        "--new-session",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--cap-drop",
        "ALL",
    ]
}

/// bubblewrap's arguments for one call: the whole filesystem read-only, the roots and temp dir writable, the files in
/// a root that would run code later re-bound read-only, credential stores and the held output masked. Unlike
/// Seatbelt's regexes, these are paths that exist NOW at the top of each root; see LIMITS in docs/SANDBOX.md.
pub fn bwrap_args(plan: &Plan, cwd: &Path) -> Vec<OsString> {
    bwrap_args_with(plan, cwd, &Hides::default())
}

/// [`bwrap_args`] with the person's hiding rules: a root's top secret a `show` decided is not masked, and each path a
/// `hide` decided ([`Hides::masks`]) is, after the default masks. A mask is never skipped for a path the call names
/// under it: that path is bound back, read-only, over the mask. A `show` under a masked directory is not released.
pub fn bwrap_args_with(plan: &Plan, cwd: &Path, hides: &Hides) -> Vec<OsString> {
    let mut a: Vec<OsString> = bwrap_fixed_args().into_iter().map(OsString::from).collect();
    if !plan.outlives_host {
        a.push("--die-with-parent".into());
    }
    let mut push = |xs: &[&OsString]| a.extend(xs.iter().map(|x| (*x).clone()));
    let s = |x: &str| OsString::from(x);
    push(&[&s("--ro-bind"), &s("/"), &s("/"), &s("--dev"), &s("/dev"), &s("--proc"), &s("/proc")]);
    for r in plan.roots.iter().chain(std::iter::once(&plan.tmp)) {
        push(&[&s("--bind"), &r.clone().into(), &r.clone().into()]);
    }
    for r in &plan.roots {
        // Every protected name, from the lists the grants and the tripwire read, so a name added there is bound here.
        for rel in protected_rels() {
            let p = r.join(rel);
            if std::fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink()) {
                push(&[&s("--ro-bind"), &p.clone().into(), &p.into()]);
            }
        }
    }
    let mut masks: Vec<PathBuf> = plan.hidden.clone();
    if let Some(home) = &plan.home {
        masks.extend(DENY_READ_DIRS.iter().map(|d| home.join(d)));
        masks.extend(DENY_READ_FILES.iter().map(|f| home.join(f)));
    }
    // A `show` releases a default hold at a root's top as naming does, but is not a naming: it is neither masked nor
    // bound back.
    let unheld: Vec<PathBuf> = plan.allow_read.iter().chain(&hides.shown).cloned().collect();
    masks.extend(root_top_secrets_with(&plan.roots, &unheld, &hides.earlier));
    // Naming a path re-allows its READ, and only its own: a mask over a directory stays when a call names a file
    // under it, and a named path is never masked itself.
    for m in masks.iter().filter(|m| !plan.allow_read.contains(m)) {
        match std::fs::symlink_metadata(m) {
            Ok(md) if md.is_dir() => push(&[&s("--tmpfs"), &m.clone().into()]),
            Ok(md) if md.is_file() => push(&[&s("--ro-bind"), &s("/dev/null"), &m.clone().into()]),
            _ => {}
        }
    }
    // A mask under a directory already masked is a path in the tmpfs, so it is left out.
    let hide_masks: Vec<&PathBuf> =
        hides.masks.iter().filter(|m| !hides.masks.iter().any(|o| o != *m && m.starts_with(o) && o.is_dir())).collect();
    for m in &hide_masks {
        match std::fs::metadata(m) {
            Ok(md) if md.is_dir() => push(&[&s("--tmpfs"), &(*m).clone().into()]),
            Ok(md) if md.is_file() => push(&[&s("--ro-bind"), &s("/dev/null"), &(*m).clone().into()]),
            _ => {}
        }
    }
    // What naming released is bound back read-only over both kinds of mask and the roots' writable binds: a named file
    // under a masked directory or a hide, a named held file, and a root-top secret the naming opened (a hardlink to the
    // named inode, a held-name link's target). A bind lands on the file, so a link through to it reads it too.
    let mut opened: Vec<PathBuf> = plan
        .allow_read
        .iter()
        .filter(|n| masks.iter().any(|m| n.starts_with(m)) || hide_masks.iter().any(|m| n.starts_with(m)))
        .cloned()
        .collect();
    opened.extend(
        root_top_secrets_with(&plan.roots, &hides.shown, &hides.earlier).into_iter().filter(|p| !masks.contains(p)),
    );
    opened.sort();
    opened.dedup();
    for n in opened {
        if std::fs::symlink_metadata(&n).is_ok_and(|md| md.is_file()) {
            push(&[&s("--ro-bind"), &n.clone().into(), &n.into()]);
        }
    }
    // A credentialed call's proxy socket: its own directory, bound after the masks (the session's socket directory is
    // among `hidden`), so no other call's socket is reachable.
    if let Some(dir) = plan.proxy_socket.as_ref().and_then(|p| p.parent()) {
        push(&[&s("--bind"), &dir.into(), &dir.into()]);
    }
    push(&[&s("--chdir"), &cwd.into()]);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- profile text ---

    fn plan() -> Plan {
        Plan {
            roots: vec![PathBuf::from("/w/proj")],
            tmp: PathBuf::from("/t/s/tmp/c1"),
            hidden: vec![PathBuf::from("/t/s/out")],
            allow_read: vec![],
            home: Some(PathBuf::from("/home/u")),
            outlives_host: false,
            write: WriteScope::Today,
            exec: ExecScope::Any,
            proxy: None,
            proxy_socket: None,
        }
    }

    #[test]
    fn the_profile_denies_by_default_and_writes_only_to_the_roots_and_tmp() {
        let p = seatbelt_profile(&plan());
        assert!(p.starts_with("(version 1)\n(deny default)"));
        assert!(!p.contains("(allow network"), "no network rule may be allowed");
        assert!(p.contains("(allow file-write* (subpath \"/w/proj\") (subpath \"/t/s/tmp/c1\")"));
        assert!(p.contains("(deny file-write* (subpath \"/t/s/out\"))"));
    }

    #[test]
    fn only_a_credentialed_plan_opens_the_network_and_only_to_its_proxy() {
        let p = seatbelt_profile(&Plan { proxy: Some(50123), ..plan() });
        assert!(p.contains("(allow network-outbound (remote ip \"localhost:50123\"))"));
        assert!(p.contains("(allow mach-lookup (global-name \"com.apple.trustd.agent\"))"));
        assert_eq!(p.matches("network-outbound").count(), 1, "one address, one rule");
        assert!(!p.contains("remote tcp") && !p.contains("mDNSResponder"), "no port at any address, no resolver");
        assert!(!seatbelt_profile(&plan()).contains("trustd.agent"));
        let bwrap = Availability {
            kind: Some(Kind::Bwrap),
            program: None,
            available: true,
            reason: None,
            landlock_abi: Some(6),
        };
        let cred = Plan { proxy: Some(18443), proxy_socket: Some(PathBuf::from("/t/s/sock/c1/p.sock")), ..plan() };
        assert!(bwrap.can_hold(&cred), "bwrap with Landlock holds a credentialed call through its forwarder");
        assert!(bwrap.holds_credentials());
        let no_landlock = Availability { landlock_abi: None, ..bwrap.clone() };
        assert!(!no_landlock.can_hold(&cred), "without Landlock there is no exec-under, so no forwarder");
        assert!(!no_landlock.holds_credentials());
        assert!(!Availability { available: false, ..bwrap }.holds_credentials());
    }

    #[test]
    fn a_credentialed_bwrap_call_binds_its_own_socket_dir_after_the_masks_and_forwards_through_exec_under() {
        let cred = Plan {
            hidden: vec![PathBuf::from("/t/s/out"), PathBuf::from("/t/s/sock")],
            proxy: Some(18443),
            proxy_socket: Some(PathBuf::from("/t/s/sock/c1/p.sock")),
            ..plan()
        };
        let args: Vec<String> =
            bwrap_args(&cred, Path::new("/w/proj")).iter().map(|a| a.to_string_lossy().into()).collect();
        assert!(args.iter().any(|a| a == "--unshare-net"), "the call keeps no network of its own");
        let bind = args.windows(3).position(|w| w == ["--bind", "/t/s/sock/c1", "/t/s/sock/c1"]);
        assert!(bind.is_some(), "the call's socket dir is bound: {args:?}");
        assert!(!args.iter().any(|a| a == "/t/s/sock/c1/p.sock"), "the dir is bound, not the socket itself");
        assert!(!bwrap_args(&plan(), Path::new("/w/proj")).iter().any(|a| a.to_string_lossy().contains("sock")));
        let rules = landlock_rules(&cred, 6);
        assert_eq!(rules.forward, Some(Forward { port: 18443, socket: PathBuf::from("/t/s/sock/c1/p.sock") }));
        assert_eq!(landlock_rules(&plan(), 6).forward, None);
        let json = serde_json::to_string(&landlock_rules(&plan(), 6)).unwrap();
        assert!(!json.contains("forward"), "an ordinary ruleset's wire shape is unchanged: {json}");
    }

    // --- the person's hiding rules ---

    fn entry(id: &str, effect: Effect, src: &str) -> Entry {
        Entry::new(id, effect, src).unwrap()
    }

    fn hides(list: Vec<Entry>) -> Hides {
        Hides { list, ..Hides::default() }
    }

    /// The index of the first profile line holding `needle`.
    fn line_of(p: &str, needle: &str) -> usize {
        p.lines().position(|l| l.contains(needle)).unwrap_or_else(|| panic!("{needle:?} not in\n{p}"))
    }

    #[test]
    fn seatbelt_hide_rules_follow_the_template_allow_in_list_order_and_precede_the_re_denies() {
        let h = hides(vec![entry("h1", Effect::Hide, "/w/proj/notes"), entry("s1", Effect::Show, "/w/proj/.env")]);
        let mut pl = plan();
        pl.allow_read.push(PathBuf::from("/w/proj/notes/ok.txt"));
        let p = seatbelt_profile_with(&pl, &h);
        let lines: Vec<&str> = p.lines().collect();
        let template = line_of(&p, "(allow file-read* (regex \"/\\\\.[eE][nN][vV]\\\\.[eE][xX]");
        let hide = line_of(&p, "(deny file-read* (regex \"^/[wW]/[pP][rR][oO][jJ]/[nN][oO][tT][eE][sS](/|$)\"))");
        let show = line_of(&p, "(allow file-read* (regex \"^/[wW]/[pP][rR][oO][jJ]/\\\\.[eE][nN][vV]$\"))");
        assert!(template < hide && hide < show, "{p}");
        // After the list: the credential directories and the held output denied again, the named path allowed last.
        let re_deny = lines
            .iter()
            .rposition(|l| l.starts_with("(deny file-read*") && l.contains("(subpath \"/t/s/out\")"))
            .unwrap();
        assert!(show < re_deny, "{p}");
        let named = line_of(&p, "(allow file-read* (literal \"/w/proj/notes/ok.txt\"))");
        assert!(re_deny < named, "{p}");
    }

    #[test]
    fn seatbelt_a_show_writes_only_inside_the_roots_and_never_a_protected_name() {
        let h = hides(vec![entry("h1", Effect::Hide, "/w/proj/k"), entry("s1", Effect::Show, "/w/proj/.claude/x")]);
        let p = seatbelt_profile_with(&plan(), &h);
        let w = line_of(&p, "(allow file-write* (require-all (regex \"^/[wW]/[pP][rR][oO][jJ]/\\\\.[cC]");
        assert!(p.lines().nth(w).unwrap().contains("(require-any (subpath \"/w/proj\"))"), "{p}");
        let hide_w = line_of(&p, "(deny file-write* (regex \"^/[wW]/[pP][rR][oO][jJ]/[kK](/|$)\"))");
        assert!(hide_w < w, "list order: {p}");
        // Every protected name is denied again after the list.
        let protect = p
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains("[cC][lL][aA][uU][dD][eE](/|$)") && l.starts_with("(deny file-write*"))
            .map(|(i, _)| i)
            .max()
            .unwrap();
        assert!(w < protect, "{p}");
        // `write: "none"`: a show allows no write at all.
        let none = seatbelt_profile_with(&Plan { write: WriteScope::None, ..plan() }, &h);
        assert!(!none.contains("(allow file-write* (require-all"), "{none}");
    }

    #[test]
    fn seatbelt_without_a_list_is_todays_profile() {
        assert_eq!(seatbelt_profile_with(&plan(), &Hides::default()), seatbelt_profile(&plan()));
        assert_eq!(
            bwrap_args_with(&plan(), Path::new("/w/proj"), &Hides::default()),
            bwrap_args(&plan(), Path::new("/w/proj"))
        );
    }

    #[test]
    fn resolve_hides_counts_what_the_list_decides_as_a_hide_and_the_call_does_not_name() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        for f in ["n/a.txt", "n/b.txt", "n/c.txt"] {
            std::fs::create_dir_all(r.join(f).parent().unwrap()).unwrap();
            std::fs::write(r.join(f), "x").unwrap();
        }
        std::fs::write(r.join(".env"), "S").unwrap();
        let rs = r.display();
        let list = vec![
            entry("h1", Effect::Hide, &format!("{rs}/n/*")),
            entry("s1", Effect::Show, &format!("{rs}/n/b.txt")),
            entry("s2", Effect::Show, &format!("{rs}/.env")),
        ];
        let h = resolve_hides(list, std::slice::from_ref(&r), &[r.join("n/c.txt")], true).unwrap();
        assert_eq!(h.held, vec![r.join("n/a.txt")], "b.txt is shown by a later entry, c.txt is named");
        assert_eq!(h.masks, vec![r.join("n/a.txt")]);
        assert_eq!(h.shown, vec![r.join(".env")]);
        assert!(h.targets.is_empty());
    }

    #[test]
    fn root_top_groups_are_one_file_under_every_root_top_name_with_which_names_are_held() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        std::fs::write(r.join(".env.example"), "T").unwrap();
        symlink(".env.example", r.join(".env")).unwrap();
        std::fs::write(r.join(".netrc"), "N").unwrap();
        std::fs::hard_link(r.join(".netrc"), r.join("notes.txt")).unwrap();
        let m = |p: &str, held_name: bool| Member { path: r.join(p), held_name, earlier: false };
        let roots = std::slice::from_ref(&r);
        let mut got = root_top_groups(roots, &[]);
        got.sort_by(|a, b| a[0].path.cmp(&b[0].path));
        assert_eq!(
            got,
            vec![vec![m(".env", true), m(".env.example", false)], vec![m(".netrc", true), m("notes.txt", false)]]
        );
        assert_eq!(root_top_groups(roots, &[r.join(".env.example")]).len(), 1, "a named target takes its link's group");
    }

    #[test]
    fn resolve_hides_releases_a_group_whole_or_reports_each_show_against_each_holding_member() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        std::fs::write(r.join(".env.example"), "T").unwrap();
        symlink(".env.example", r.join(".env")).unwrap();
        let (env, tpl) = (r.join(".env"), r.join(".env.example"));
        let roots = std::slice::from_ref(&r);
        let un = |id: &str, link: &Path, by: Option<&str>| Unapplied {
            id: id.into(),
            link: link.to_path_buf(),
            held_by: by.map(String::from),
            held_earlier: false,
        };
        let p = |x: &Path| x.to_string_lossy().into_owned();
        // The held name shown: both names released, nothing reported.
        let h = resolve_hides(vec![entry("s1", Effect::Show, &p(&env))], roots, &[], true).unwrap();
        assert_eq!((h.shown, h.unapplied), (vec![env.clone(), tpl.clone()], vec![]));
        // The template alone shown: held, reported against the link, no rule as the cause.
        let h = resolve_hides(vec![entry("s1", Effect::Show, &p(&tpl))], roots, &[], true).unwrap();
        assert_eq!((h.shown, h.unapplied), (vec![], vec![un("s1", &env, None)]));
        // Both shown, but a later hide decides the template: held, reported against it with the hide's id.
        let list =
            vec![entry("s1", Effect::Show, &format!("{}/.env*", r.display())), entry("h1", Effect::Hide, &p(&tpl))];
        let h = resolve_hides(list, roots, &[], true).unwrap();
        assert_eq!((h.shown, h.unapplied), (vec![], vec![un("s1", &tpl, Some("h1"))]));
        // A call that names the template names the group away: nothing to release, nothing reported.
        let h =
            resolve_hides(vec![entry("s1", Effect::Show, &p(&tpl))], roots, std::slice::from_ref(&tpl), true).unwrap();
        assert_eq!((h.shown, h.unapplied), (vec![], vec![]));
        let j = Hides { unapplied: vec![un("s1", &env, None), un("s2", &tpl, Some("h1"))], ..Hides::default() };
        assert_eq!(
            j.unapplied_json(),
            serde_json::json!([{ "id": "s1", "link": env }, { "id": "s2", "link": tpl, "heldBy": "h1" }])
        );
    }

    #[test]
    fn a_file_the_session_held_earlier_stays_held_under_any_root_top_name_and_no_show_releases_it_alone() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        std::fs::write(r.join(".env.example"), "T").unwrap();
        symlink(".env.example", r.join(".env")).unwrap();
        let (env, tpl) = (r.join(".env"), r.join(".env.example"));
        let roots = std::slice::from_ref(&r);
        let md = std::fs::metadata(&tpl).unwrap();
        let earlier: Earlier = [(md.dev(), md.ino())].into();
        let p = |x: &Path| x.to_string_lossy().into_owned();
        let show_tpl = || vec![entry("s1", Effect::Show, &p(&tpl))];
        // While the held name reaches the template, the group rule is unchanged: reported against `.env` alone.
        let h = resolve_hides_with(show_tpl(), roots, &[], true, &earlier).unwrap();
        let un = Unapplied { id: "s1".into(), link: env.clone(), held_by: None, held_earlier: false };
        assert_eq!((h.shown, h.unapplied), (vec![], vec![un]));
        // ... and showing both names still releases both: a held NAME keeps today's show.
        let both = vec![entry("s1", Effect::Show, &format!("{}/.env*", r.display()))];
        let h = resolve_hides_with(both.clone(), roots, &[], true, &earlier).unwrap();
        assert_eq!(h.shown, vec![env.clone(), tpl.clone()]);

        // The link removed (`rm .env` succeeds on Linux): with no memory the template reads as an ordinary file.
        std::fs::remove_file(&env).unwrap();
        assert_eq!(root_top_secrets(roots, &[]), Vec::<PathBuf>::new(), "the gap the memory closes");
        // Remembered, it is held, and a standing show of its name does not release it: reported as held earlier.
        assert_eq!(root_top_secrets_with(roots, &[], &earlier), vec![tpl.clone()]);
        let h = resolve_hides_with(show_tpl(), roots, &[], true, &earlier).unwrap();
        let un = Unapplied { id: "s1".into(), link: tpl.clone(), held_by: None, held_earlier: true };
        assert_eq!((h.shown.clone(), h.unapplied.clone()), (vec![], vec![un]));
        assert_eq!(h.unapplied_json(), serde_json::json!([{ "id": "s1", "link": tpl, "heldEarlier": true }]));
        let h = resolve_hides_with(both, roots, &[], true, &earlier).unwrap();
        assert_eq!(h.shown, Vec::<PathBuf>::new(), "a show of `.env*` releases nothing held earlier");
        // A call that names it is not held from it, as for any held file.
        assert_eq!(root_top_secrets_with(roots, std::slice::from_ref(&tpl), &earlier), Vec::<PathBuf>::new());

        // The link moved to another root-top name: the template is held, and the plain-name link is not a member.
        symlink(".env.example", r.join("y")).unwrap();
        assert_eq!(root_top_secrets_with(roots, &[], &earlier), vec![tpl.clone()]);
        // A hardlink of the template under a plain name joins the remembered file's group.
        std::fs::hard_link(&tpl, r.join("copy")).unwrap();
        assert_eq!(root_top_secrets_with(roots, &[], &earlier), vec![tpl.clone(), r.join("copy")]);
        // Both bound by the sandbox: Linux masks the file, macOS denies its literal.
        let hides = Hides { earlier: earlier.clone(), ..Hides::default() };
        let pl = Plan { roots: vec![r.clone()], ..plan() };
        let args: Vec<String> =
            bwrap_args_with(&pl, &r, &hides).iter().map(|a| a.to_string_lossy().into_owned()).collect();
        assert!(args.iter().any(|a| *a == p(&tpl)), "Linux masks the remembered template: {args:?}");
        assert!(seatbelt_profile_with(&pl, &hides).contains(&lit(&tpl)), "macOS denies the remembered template");
    }

    #[test]
    fn resolve_hides_holds_a_symlinks_target_and_denies_its_realpath() {
        let d = tempfile::tempdir().unwrap();
        let o = tempfile::tempdir().unwrap();
        let (r, out) = (d.path().canonicalize().unwrap(), o.path().canonicalize().unwrap());
        std::fs::write(out.join("secret"), "S").unwrap();
        std::os::unix::fs::symlink(out.join("secret"), r.join("link")).unwrap();
        let h = resolve_hides(
            vec![entry("h1", Effect::Hide, &format!("{}/link", r.display()))],
            std::slice::from_ref(&r),
            &[],
            true,
        )
        .unwrap();
        assert_eq!(h.held, vec![r.join("link")]);
        assert_eq!(h.masks, vec![out.join("secret")], "Linux masks the file the link reaches");
        assert_eq!(h.targets, vec![out.join("secret")], "macOS denies the realpath by name");
    }

    #[test]
    fn resolve_hides_past_the_match_limit_fails_on_linux_naming_the_entry_and_only_informs_on_macos() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        for i in 0..=HIDE_MATCHES_MAX {
            std::fs::write(r.join(format!("f{i}")), "x").unwrap();
        }
        let list = vec![entry("many", Effect::Hide, &format!("{}/*", r.display()))];
        let (id, msg) = resolve_hides(list.clone(), std::slice::from_ref(&r), &[], true).unwrap_err();
        assert_eq!(id, "many");
        assert!(msg.contains("\"many\"") && msg.contains("256"), "{msg}");
        assert!(resolve_hides(list, &[r], &[], false).is_ok());
    }

    #[test]
    fn bwrap_masks_each_hide_after_the_defaults_binds_a_named_file_back_and_leaves_a_shown_secret() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        std::fs::create_dir_all(r.join("priv/sub")).unwrap();
        std::fs::write(r.join("priv/sub/ok.txt"), "x").unwrap();
        std::fs::write(r.join("key.pem"), "x").unwrap();
        std::fs::write(r.join(".env"), "S").unwrap();
        let h = Hides {
            masks: vec![r.join("key.pem"), r.join("priv"), r.join("priv/sub/ok.txt")],
            shown: vec![r.join(".env")],
            ..Hides::default()
        };
        let pl = Plan { roots: vec![r.clone()], allow_read: vec![r.join("priv/sub/ok.txt")], home: None, ..plan() };
        let a: Vec<String> = bwrap_args_with(&pl, &r, &h).iter().map(|x| x.to_string_lossy().into_owned()).collect();
        let s = |p: &str| r.join(p).to_string_lossy().into_owned();
        let at = |w: &[&str]| a.windows(w.len()).position(|x| x == w).unwrap_or_else(|| panic!("{w:?} not in {a:?}"));
        let tmpfs = at(&["--tmpfs", &s("priv")]);
        at(&["--ro-bind", "/dev/null", &s("key.pem")]);
        let back = at(&["--ro-bind", &s("priv/sub/ok.txt"), &s("priv/sub/ok.txt")]);
        assert!(tmpfs < back, "the named file is bound back over the mask: {a:?}");
        assert!(!a.contains(&s(".env")), "a shown secret is not masked: {a:?}");
        assert_eq!(
            a.iter().filter(|x| **x == s("priv/sub/ok.txt")).count(),
            2,
            "a mask under a masked directory is left out: {a:?}"
        );
    }

    // --- the envelope: every accepted value is a SUBSET of today's Plan ---

    #[test]
    fn every_envelope_value_is_a_subset_of_todays_plan() {
        let root = tempfile::tempdir().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("inside"), "x").unwrap();
        std::fs::write(root.path().join("README.md"), "x").unwrap();
        std::fs::create_dir(root.path().join("src")).unwrap();
        std::fs::create_dir(root.path().join(".git")).unwrap();
        std::fs::write(root.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir(root.path().join(".git/objects")).unwrap();
        std::fs::create_dir(root.path().join(".vscode")).unwrap();
        std::fs::create_dir(root.path().join("dangling")).unwrap();
        std::fs::remove_dir(root.path().join("dangling")).unwrap();
        // a live symlink and a dangling one: neither may be granted
        std::os::unix::fs::symlink(root.path().join("src"), root.path().join("link")).unwrap();
        std::os::unix::fs::symlink(root.path().join("nowhere"), root.path().join("stale")).unwrap();

        let today = Plan {
            roots: vec![root.path().to_path_buf()],
            tmp: tmp.path().to_path_buf(),
            hidden: vec![],
            allow_read: vec![],
            home: None,
            outlives_host: false,
            write: WriteScope::Today,
            exec: ExecScope::Any,
            proxy: None,
            proxy_socket: None,
        };

        // write: none drops every root write, keeps tmp
        let none = Plan { write: WriteScope::None, ..today.clone() };
        let rules = landlock_rules(&none, 3);
        assert!(rules.write_edit.is_empty(), "write: none grants no root: {:?}", rules.write_edit);
        assert!(rules.write_files.is_empty(), "write: none grants no root file ops: {:?}", rules.write_files);
        assert_eq!(rules.write_trees, vec![tmp.path().to_path_buf()]);
        let p = seatbelt_profile(&none);
        assert!(!p.contains(&format!("(subpath {})", lit(root.path()))), "write: none may not write a root");
        assert!(p.contains(&format!("(subpath {})", lit(tmp.path()))), "write: none keeps tmp");

        // exec: program-only narrows to the named set
        let sh = PathBuf::from("/bin/sh");
        let only = Plan { exec: ExecScope::ProgramOnly(vec![sh.clone()]), ..today.clone() };
        let rules = landlock_rules(&only, 3);
        assert_eq!(rules.exec, vec![sh.clone()]);
        let p = seatbelt_profile(&only);
        assert!(p.contains("(deny process-exec)"));
        assert!(p.contains(&format!("(allow process-exec (literal {}))", lit(&sh))));

        // today's floor (an absent envelope) writes the roots in full: the gap stays
        let rules = landlock_rules(&today, 3);
        assert!(rules.exec.is_empty(), "exec: any does not handle EXECUTE");
        assert!(rules.write_edit.is_empty());
        assert!(rules.write_files.is_empty());
        assert!(rules.write_trees.contains(&root.path().to_path_buf()), "today writes the root itself");
        assert!(rules.write_trees.contains(&tmp.path().to_path_buf()));
        let p = seatbelt_profile(&today);
        assert!(
            !p.contains("file-write-create"),
            "today's Seatbelt profile does not withhold create at the top level: {p}"
        );

        // write: roots is a SUBSET of today: name-immutable top level, directories only below it
        let roots = Plan { write: WriteScope::Roots, ..today.clone() };
        let rules = landlock_rules(&roots, 3);
        assert_eq!(rules.write_edit, vec![root.path().to_path_buf()], "the root is edit-only");
        assert_eq!(rules.write_files, vec![root.path().join(".git")], "only .git gets file-level ops");
        assert!(rules.write_trees.contains(&tmp.path().to_path_buf()));
        assert!(rules.write_trees.contains(&root.path().join("src")), "an existing directory is writable");
        assert!(rules.write_trees.contains(&root.path().join(".git").join("objects")));
        assert!(
            !rules.write_trees.iter().any(|p| p.ends_with(".vscode")),
            "protected names are not granted: {:?}",
            rules.write_trees
        );
        assert!(!rules.write_trees.iter().any(|p| p.ends_with(".git")), ".git is file-ops only, not a write tree");
        assert!(!rules.write_trees.iter().any(|p| p.ends_with("README.md")), "a file child needs no grant");
        assert!(!rules.write_trees.iter().any(|p| p.ends_with("HEAD")), "a .git file child needs no grant");
        assert!(!rules.write_trees.iter().any(|p| p.ends_with("link")), "a symlink is never granted");
        assert!(!rules.write_trees.iter().any(|p| p.ends_with("stale")), "a dangling symlink is never granted");
        // the same universal on Seatbelt: create and unlink of a name directly under a root are denied
        let p = seatbelt_profile(&roots);
        let top = re(&format!("^{}/[^/]+$", ci(&root.path().to_string_lossy())));
        assert!(p.contains(&format!("(deny file-write-create {top})")), "missing create deny: {p}");
        assert!(p.contains(&format!("(deny file-write-unlink {top})")), "missing unlink deny: {p}");
    }

    #[test]
    fn a_named_secret_is_re_allowed_after_the_credential_denies() {
        let mut pl = plan();
        pl.allow_read.push(PathBuf::from("/home/u/.ssh/id_ed25519.pub"));
        let p = seatbelt_profile(&pl);
        let deny = p.find("(deny file-read*").unwrap();
        let allow = p.find("(allow file-read* (literal \"/home/u/.ssh/id_ed25519.pub\"))").unwrap();
        assert!(allow > deny);
    }

    #[test]
    fn dotenv_files_are_denied_at_any_depth_on_macos() {
        let p = seatbelt_profile(&plan());
        let deny = p.lines().find(|l| l.starts_with("(deny file-read*")).unwrap();
        assert!(deny.contains(&re(&format!("/{}$", ci(".env")))), "{deny}");
        assert!(deny.contains(&re(&format!("/{}[^/]*$", ci(".env.")))), "{deny}");
    }

    #[test]
    fn root_top_secrets_are_dotenv_files_and_held_name_links_at_the_top_not_named() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        for f in [".env", ".ENV.local", ".env.production", ".envrc", ".environment", "env", "sub/.env"] {
            std::fs::create_dir_all(r.join(f).parent().unwrap()).unwrap();
            std::fs::write(r.join(f), "").unwrap();
        }
        std::fs::create_dir(r.join(".env.d")).unwrap();
        std::os::unix::fs::symlink(r.join(".env"), r.join(".env.link")).unwrap();
        let roots = vec![r.to_path_buf()];
        let got = root_top_secrets(&roots, &[]);
        // `.env.link` has a held name, so it is listed, and its target `.env` is held with it.
        assert_eq!(got, vec![r.join(".ENV.local"), r.join(".env"), r.join(".env.link"), r.join(".env.production")]);
        // Naming `.env` opens the file, and the link that resolves to it with it.
        assert_eq!(root_top_secrets(&roots, &[r.join(".env")]), vec![r.join(".ENV.local"), r.join(".env.production")]);
    }

    #[test]
    fn the_dotenv_templates_are_not_root_top_secrets_in_any_case() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        for f in [".env.example", ".ENV.Sample", ".env.template", ".env.examples", ".env.example.local"] {
            std::fs::write(r.join(f), "").unwrap();
        }
        let got = root_top_secrets(&[r.to_path_buf()], &[]);
        assert_eq!(got, vec![r.join(".env.example.local"), r.join(".env.examples")], "exact names only");
    }

    #[test]
    fn the_credential_files_at_a_roots_top_are_root_top_secrets_like_a_dotenv_file() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        for f in [".netrc", ".Git-Credentials", ".pgpass", ".envrc", "x.env", "netrc"] {
            std::fs::write(r.join(f), "").unwrap();
        }
        let got = root_top_secrets(&[r.to_path_buf()], &[]);
        assert_eq!(got, vec![r.join(".Git-Credentials"), r.join(".netrc"), r.join(".pgpass")]);
    }

    #[test]
    fn a_root_top_symlink_with_a_held_name_is_listed_and_its_target_held_with_it() {
        let (root, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let r = root.path().canonicalize().unwrap();
        let o = outside.path().canonicalize().unwrap();
        std::fs::write(r.join("config.txt"), "S").unwrap();
        std::fs::hard_link(r.join("config.txt"), r.join("copy.txt")).unwrap();
        std::fs::write(o.join("prod"), "P").unwrap();
        std::fs::create_dir(r.join("dir")).unwrap();
        let link = |t: &Path, l: &str| std::os::unix::fs::symlink(t, r.join(l)).unwrap();
        link(Path::new("config.txt"), ".env");
        link(&o.join("prod"), ".env.production");
        link(Path::new("missing"), ".env.local");
        link(Path::new("dir"), ".env.d");
        link(Path::new("/dev/null"), ".env.null");
        link(Path::new("config.txt"), "notes.txt");
        let mut want =
            vec![r.join(".env"), r.join(".env.production"), r.join("config.txt"), r.join("copy.txt"), o.join("prod")];
        want.sort();
        let roots = std::slice::from_ref(&r);
        assert_eq!(
            root_top_secrets(roots, &[]),
            want,
            "a dangling link, a directory, a device and an unheld name are not"
        );
        assert!(
            !root_top_secrets(roots, &[r.join(".env")]).contains(&r.join("config.txt")),
            "naming the link opens its target"
        );
        // A template a held-name link resolves to is the live env file, held with the link; one nothing points at is not.
        let t = tempfile::tempdir().unwrap();
        let tr = t.path().canonicalize().unwrap();
        std::fs::write(tr.join(".env.example"), "LIVE").unwrap();
        std::fs::write(tr.join(".env.sample"), "TEMPLATE").unwrap();
        std::os::unix::fs::symlink(".env.example", tr.join(".env")).unwrap();
        assert_eq!(root_top_secrets(std::slice::from_ref(&tr), &[]), vec![tr.join(".env"), tr.join(".env.example")]);
    }

    #[test]
    fn a_root_top_hardlink_to_a_deeper_dotenv_file_is_not_a_root_top_secret() {
        // The documented gap: only the dotenv files AT a root's top are matched by inode.
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        std::fs::create_dir(r.join("app")).unwrap();
        std::fs::write(r.join("app/.env"), "S").unwrap();
        std::fs::hard_link(r.join("app/.env"), r.join("notes.txt")).unwrap();
        assert_eq!(root_top_secrets(&[r.to_path_buf()], &[]), Vec::<PathBuf>::new());
    }

    #[test]
    fn a_root_top_hardlink_to_a_hidden_dotenv_file_is_a_root_top_secret() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (ra, rb) = (a.path(), b.path());
        std::fs::create_dir(ra.join("sub")).unwrap();
        std::fs::write(ra.join(".env"), "S").unwrap();
        std::fs::write(ra.join("plain.txt"), "P").unwrap();
        std::fs::write(ra.join("other"), "O").unwrap();
        std::fs::hard_link(ra.join("other"), ra.join("other-link")).unwrap();
        for l in ["notes.txt", ".env.example", "sub/deep.txt"] {
            std::fs::hard_link(ra.join(".env"), ra.join(l)).unwrap();
        }
        std::fs::hard_link(ra.join(".env"), rb.join("cross.txt")).unwrap();
        let roots = vec![ra.to_path_buf(), rb.to_path_buf()];
        let mut want = vec![ra.join(".env"), ra.join(".env.example"), ra.join("notes.txt"), rb.join("cross.txt")];
        want.sort();
        assert_eq!(root_top_secrets(&roots, &[]), want, "a template that IS the .env inode is hidden; sub/ is the gap");
        assert_eq!(
            root_top_secrets(&roots, &[ra.join(".env")]),
            Vec::<PathBuf>::new(),
            "naming the .env opens its links"
        );
        let mut want = vec![ra.join(".env"), ra.join(".env.example"), rb.join("cross.txt")];
        want.sort();
        assert_eq!(root_top_secrets(&roots, &[ra.join("notes.txt")]), want, "naming a link opens only the link");
    }

    #[test]
    fn the_macos_profile_reopens_the_templates_and_then_denies_dirs_hidden_and_links_again() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        std::fs::write(r.join(".env"), "S").unwrap();
        std::fs::hard_link(r.join(".env"), r.join("notes.txt")).unwrap();
        let mut pl = plan();
        pl.roots = vec![r.to_path_buf()];
        let p = seatbelt_profile(&pl);
        let at = |needle: &str| p.find(needle).unwrap_or_else(|| panic!("{needle} in {p}"));
        let template = at(&format!("(allow file-read* {}", re(&format!("/{}$", ci(".env.example")))));
        let first = at("(deny file-read*");
        let again = p[template..].find("(deny file-read*").map(|i| i + template).expect("a deny after the templates");
        assert!(first < template);
        let line = p[again..].lines().next().unwrap();
        assert!(line.contains(&format!("(literal {})", lit(&r.join("notes.txt")))), "{line}");
        assert!(line.contains(&re(&format!("/{}(/|$)", ci(".ssh")))), "{line}");
        assert!(
            !line.contains(&re(&format!("/{}[^/]*$", ci(".env.")))),
            "the prefixes stay before the templates: {line}"
        );
    }

    #[test]
    fn bwrap_masks_the_dotenv_files_at_each_roots_top_unless_named() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        std::fs::create_dir(r.join("sub")).unwrap();
        for f in [".env", ".env.local", ".envrc", "sub/.env"] {
            std::fs::write(r.join(f), "").unwrap();
        }
        let mut pl = plan();
        pl.roots = vec![r.to_path_buf()];
        pl.home = None;
        let masked = |pl: &Plan| -> Vec<String> {
            let a: Vec<String> = bwrap_args(pl, r).iter().map(|s| s.to_string_lossy().into_owned()).collect();
            a.windows(3).filter(|w| w[0] == "--ro-bind" && w[1] == "/dev/null").map(|w| w[2].clone()).collect()
        };
        let show = |f: &str| r.join(f).display().to_string();
        assert_eq!(masked(&pl), vec![show(".env"), show(".env.local")], "sub/.env is the documented Linux gap");
        pl.allow_read.push(r.join(".env"));
        assert_eq!(masked(&pl), vec![show(".env.local")], "a named file is not masked");
    }

    #[test]
    fn literals_and_regexes_are_escaped() {
        assert_eq!(lit(Path::new("/a\"b\\c")), "\"/a\\\"b\\\\c\"");
        assert_eq!(ci(".git/x"), "\\.[gG][iI][tT]/[xX]");
    }

    #[test]
    fn bwrap_a_named_file_under_a_credential_dir_keeps_the_mask_and_is_bound_back_read_only() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        std::fs::create_dir(h.join(".ssh")).unwrap();
        std::fs::write(h.join(".ssh/id_x.pub"), "").unwrap();
        let mut pl = plan();
        pl.roots = vec![];
        pl.home = Some(h.to_path_buf());
        pl.allow_read.push(h.join(".ssh/id_x.pub"));
        let a: Vec<String> = bwrap_args(&pl, h).iter().map(|s| s.to_string_lossy().into_owned()).collect();
        let ssh = h.join(".ssh").display().to_string();
        let named = h.join(".ssh/id_x.pub").display().to_string();
        let tmpfs = a.windows(2).position(|w| w[0] == "--tmpfs" && w[1] == ssh);
        let back = a.windows(3).position(|w| w[0] == "--ro-bind" && w[1] == named && w[2] == named);
        assert!(tmpfs.is_some(), "naming a file under ~/.ssh unmasked the directory: {a:?}");
        assert!(back.is_some_and(|b| b > tmpfs.unwrap()), "the named file is bound back over the mask: {a:?}");
    }

    #[test]
    fn bwrap_a_named_root_top_secret_is_bound_read_only() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        std::fs::write(r.join(".env"), "").unwrap();
        let mut pl = plan();
        pl.roots = vec![r.to_path_buf()];
        pl.home = None;
        pl.allow_read.push(r.join(".env"));
        let a: Vec<String> = bwrap_args(&pl, r).iter().map(|s| s.to_string_lossy().into_owned()).collect();
        let env = r.join(".env").display().to_string();
        let rw = a.windows(3).rposition(|w| w[0] == "--bind" && env.starts_with(&w[1]));
        let ro = a.windows(3).position(|w| w[0] == "--ro-bind" && w[1] == env && w[2] == env);
        assert!(ro.is_some_and(|ro| rw.is_none_or(|rw| ro > rw)), "a named .env is left in the writable root: {a:?}");
    }

    #[test]
    fn bwrap_masks_existing_credential_dirs_and_binds_the_roots() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        std::fs::write(home.path().join(".netrc"), "").unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".git/hooks")).unwrap();
        let pl = Plan {
            roots: vec![root.path().to_path_buf()],
            tmp: PathBuf::from("/tmp"),
            hidden: vec![],
            allow_read: vec![],
            home: Some(home.path().to_path_buf()),
            outlives_host: false,
            write: WriteScope::Roots,
            exec: ExecScope::Any,
            proxy: None,
            proxy_socket: None,
        };
        let a: Vec<String> = bwrap_args(&pl, root.path()).iter().map(|s| s.to_string_lossy().into_owned()).collect();
        let joined = a.join(" ");
        assert!(joined.contains("--unshare-net"));
        assert!(joined.contains("--die-with-parent"), "a call dies with its host unless it may be orphaned");
        let orphanable = Plan { outlives_host: true, ..pl };
        assert!(!bwrap_args(&orphanable, root.path()).iter().any(|x| x == "--die-with-parent"));
        assert!(joined.contains(&format!("--tmpfs {}", home.path().join(".ssh").display())));
        assert!(joined.contains(&format!("--ro-bind /dev/null {}", home.path().join(".netrc").display())));
        let hooks = root.path().join(".git/hooks").display().to_string();
        assert!(joined.contains(&format!("--ro-bind {hooks} {hooks}")));
        assert!(joined.find("--ro-bind / /").unwrap() < joined.find("--bind ").unwrap());
    }

    #[test]
    fn bwrap_re_binds_every_protected_name_that_exists() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".git/hooks")).unwrap();
        let rels: Vec<String> = protected_rels().collect();
        assert_eq!(rels.len(), PROTECTED_TOP.len() + PROTECTED_GIT.len());
        for rel in &rels {
            let p = root.path().join(rel);
            if !p.exists() {
                std::fs::write(&p, "").unwrap();
            }
        }
        let pl = Plan {
            roots: vec![root.path().to_path_buf()],
            tmp: PathBuf::from("/tmp"),
            hidden: vec![],
            allow_read: vec![],
            home: None,
            outlives_host: false,
            write: WriteScope::Roots,
            exec: ExecScope::Any,
            proxy: None,
            proxy_socket: None,
        };
        let a: Vec<String> = bwrap_args(&pl, root.path()).iter().map(|s| s.to_string_lossy().into_owned()).collect();
        for rel in &rels {
            let p = root.path().join(rel).display().to_string();
            assert!(
                a.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == p && w[2] == p),
                "{rel} is not re-bound read-only"
            );
        }
        // An absent name is not bound (bwrap fails on a missing source), and a symlink is never followed into a bind.
        let bare = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/etc/hostname", bare.path().join(".gitconfig")).unwrap();
        let pl = Plan { roots: vec![bare.path().to_path_buf()], ..pl };
        let a: Vec<String> = bwrap_args(&pl, bare.path()).iter().map(|s| s.to_string_lossy().into_owned()).collect();
        let bare_s = bare.path().display().to_string();
        assert!(!a.iter().any(|x| x.starts_with(&bare_s) && x != &bare_s), "{a:?}");
    }

    #[test]
    fn landlock_grants_no_protected_name_and_leaves_the_files_to_the_re_bind() {
        // Each name as a DIRECTORY, the shape that would earn a full-write grant if the enumeration missed it.
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join(".git")).unwrap();
        for rel in protected_rels() {
            std::fs::create_dir_all(root.path().join(rel)).unwrap();
        }
        let pl = Plan { roots: vec![root.path().to_path_buf()], write: WriteScope::Roots, ..plan() };
        let rules = landlock_rules(&pl, 4);
        for rel in protected_rels() {
            let p = root.path().join(&rel);
            assert!(!rules.write_trees.contains(&p) && !rules.write_files.contains(&p), "{rel} is granted write");
        }
        // The root's WriteFile|Truncate still reaches an existing protected FILE: the read-only re-bind is what holds
        // it (`bwrap_re_binds_every_protected_name_that_exists`), the second layer docs/SANDBOX.md names.
        assert_eq!(rules.write_edit, vec![root.path().to_path_buf()]);
    }

    #[test]
    fn seatbelt_denies_writing_every_protected_name() {
        let rx = deny_write_regexes();
        for rel in protected_rels() {
            assert!(rx.contains(&format!("/{}(/|$)", ci(&rel))), "{rel} has no whole-subtree deny-write regex");
        }
    }
}
