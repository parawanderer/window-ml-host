# The OS sandbox, as built

What a call can and cannot do under each platform's sandbox, what the tests prove, and where the two platforms differ.
The design is window-ml's [`SHELL.md`](https://github.com/wanderdev0/window-ml/blob/main/docs/spec/SHELL.md)
("An OS sandbox, on by default") and [`EFFECTS.md`](https://github.com/wanderdev0/window-ml/blob/main/docs/spec/EFFECTS.md)
(what an enforcer bounds); the code is `src/sandbox.rs`.

## The rule

On by default, per session (`configure { sandbox }`), and **fails closed**:

- no sandbox available → every call's facts say `sandboxed: false`, `placement: "host-plain"`, and the worker asks;
- a sandboxed call whose sandbox does not start → `done` carries `error: { code: "SandboxFailed" }` and the program never
  ran. The host never retries it unsandboxed.

Availability is measured at start-up by running `/usr/bin/true` under the same kind of profile a call gets, so
"available" means "a call would start", not "the binary exists".

## What a sandboxed call may do

The worker can narrow either bound on `start`/`pipe` with an `envelope` (`{ write, exec }`, two enums and nothing
else). Every accepted value is a SUBSET of today's floor for the same call: `write: "roots"` is narrower than the
floor (name-immutable top level, below), `write: "none"` is `$TMPDIR` alone; `exec: "any"` is the floor, `exec:
"program-only"` is the host-resolved set (the program, its `#!` interpreters and `env`'s target, each hashed path
argument's chain, and on Linux each ELF's `PT_INTERP`; on macOS also the `sh`→`bash` variant). Absent means today;
malformed is `BadRequest`, never a silent fallback. `done` always reports the scope as APPLIED, and reports
`write: "today"` for an absent envelope — `"today"` is the host's name for the floor and a worker may never send it.

| | macOS (Seatbelt, `sandbox-exec -p`) | Linux (bubblewrap + Landlock) |
| --- | --- | --- |
| Read | everything, except credential stores | the same |
| Write, absent envelope (today's floor) | the workspace roots, its own `$TMPDIR`, `/dev/null`, `/dev/std{out,err}`, `/dev/fd/*` | the same via bwrap binds; the documented gap stays (a protected name created during the call is writable) |
| Write (`write: "roots"`) | the same roots and tmp, with a NAME-IMMUTABLE top level (below) | the same via Landlock: name-immutable top level, protected names never granted (below) |
| Write (`write: "none"`) | its own `$TMPDIR` and the `/dev/*` exceptions only | the same |
| Network | nothing, loopback included | nothing (`--unshare-net`) |
| Network, a credentialed call (`credential` on `spawn`, `src/credential.rs`) | outbound TCP to its own proxy alone (`(remote ip "localhost:<port>")`, `src/proxy.rs`), which admits only `CONNECT <granted host>:443`; no DNS resolver socket; `com.apple.trustd.agent`; exec always program-only; the provider's token in the env, its config dir a throwaway under `$TMPDIR` | needs Landlock (`SandboxFailed` without it). The call keeps `--unshare-net`, so it has no network at all; the proxy listens on a unix socket in the call's own directory, bound into the sandbox (the session's socket directory is masked, so no other call's socket is visible). `exec-under` first starts `wmlhost forward`, which carries `127.0.0.1:18443` inside the namespace to that socket, then applies the call's ruleset; exec always program-only; the same token, config dir and proxy env |
| Processes (`exec: "any"`, the floor) | start any program, all inheriting the profile | the same, in a fresh PID namespace |
| Processes (`exec: "program-only"`) | only the resolved set, by `literal`; `sh -c 'ls'` cannot exec `ls` | the same, by Landlock EXECUTE grants |
| Credential stores (`.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.password-store`, `~/Library/Keychains`, `.config/gh`, `.config/gcloud`, `.netrc`, `.git-credentials`, `.pgpass`, `.env`, `.env.*`) | unreadable at ANY depth, matched by regex, case-insensitively | masked under `$HOME` only (an empty tmpfs or `/dev/null` bound over each that exists), and `.env` / `.env.*` / `.netrc` / `.git-credentials` / `.pgpass` also at the TOP of each root, with a hardlink there to one, and a symlink there with one of those names together with the regular file it resolves to, inside the roots or not (a dangling one, or one to a directory, a device or `/proc`, is not held); a deeper one is readable (the gap below); the `.env.example`, `.env.sample` and `.env.template` templates are readable on both |
| …unless the call NAMES one | a marked path argument flagged `secret` is re-allowed by a `literal` rule: the person approved this exact path; a named directory reopens its own listing, not its entries | a named FILE is bound back read-only over its mask, after every writable bind, with the other links to its inode at a root's top; a named credential DIRECTORY is not masked, so its contents are open; a path named INSIDE a masked directory releases nothing, so the call reaches none of it (macOS lists it) |
| Files that run code later (`.git/hooks/`, `.git/config`, `.gitmodules`, `.vscode/`, `.idea/`, `.claude/`, `.gitconfig`, `.mcp.json`, `.envrc`, shell rc files) | unwritable at any depth (regex), and `.git` cannot be renamed away | absent envelope: re-bound read-only where they exist at the TOP of each root when the call starts (the gap stays); `write: "roots"`: never writable, the name-immutable top level covers the ones that do not exist yet |
| The session's held output | neither readable nor writable | masked (empty tmpfs) |

Why each part exists: writes confined, or a process rewrites its way out of the network limit; network denied, or a
process sends out what it reads (Anthropic's reasoning for Claude Code's sandbox, which `SHELL.md` cites); credential
stores hidden, because under the sandbox no legitimate local call needs them (`git push` and `gh` need the network,
which is denied anyway), and a read of one is a disclosure no enforcer bounds; hooks and rc files read-only, because a
write there runs code the NEXT time the person's own unsandboxed git or shell starts.

## The person's hiding rules (`spawn.hideList`)

The worker sends the person's `hide` and `show` rules with each spawn (PROTOCOL.md, "The hide list"; window-ml's
POLICIES.md, "Hiding files"), one array in ascending precedence. `src/hide_list.rs` is the host's copy of the
extension's matcher (`src/files-hide.ts`), not `src/glob.rs`, whose `*` skips a leading dot: a host that matched fewer
paths than the extension would leave a file readable that the person hid. The entry that decides a path is the LAST
one that names it, a `hide` by the path or an ancestor and a `show` by the path exactly (`hide_list::decide`).

| | macOS (Seatbelt) | Linux (bubblewrap) |
| --- | --- | --- |
| `hide` | a read deny and a write deny by regex, one rule per entry in list order, after the dotenv templates are reopened; a held path whose realpath differs (a symlink, a path through a symlinked directory) is denied by `subpath` besides, since Seatbelt matches the real path | walked at spawn (`hide_list::walk`: no symlink entered, no name skipped), each match the list decides as a hide masked: a directory with a tmpfs, a file with `/dev/null`, a symlink's file or directory in its place; more than 256 matches in all, or a walk past 100,000 entries, is `SandboxFailed` naming the entry |
| `show` | a read allow by regex, and a write allow by regex inside the roots only, in list order; then the credential directories, the held output and every root-top secret the list did not release are denied again (reading and writing: a root-top file is released only with its whole group, PROTOCOL.md "A linked file is released whole or not at all"), and every protected name is write-denied again | a root-top secret is not masked once the list releases its whole group; a `show` under a masked directory is not released |
| A path the call names that a `hide` holds | `paths[].hiddenBy`; the worker asks, and the approved call reads it by `literal`, last | the same, bound back read-only over the mask |
| `hiddenSecrets` | every held match, as spelled, with the root-top secrets | the same |

Seatbelt's regexes match BYTES, and one non-ASCII character is two to four. So each side of the regex errs its own
safe way (`Pattern::sbpl_regex`): for a `hide`, `?` is one to four bytes, a negated class is its ASCII members or two
to four bytes, and a class with non-ASCII members is an alternation of its ASCII part and each member's bytes. For a
`show`, `?` and a negated class are one byte, so a multibyte character is never released, and a class keeps the exact
alternation. Past 256 non-ASCII members a hide's class is `?`'s form and a show's is its ASCII part. A non-ASCII
letter is not case-folded; an ASCII one is, as every other rule here.
On Linux the masks come from the host's own matcher, which matches characters, so there `?` holds `a.txt` and not
`ab.txt`, and a `show` of `.env.?` releases `.env.é`.

## What the tests show (tests/stdio.rs)

Measured on macOS 26 (Seatbelt) and on GitHub's Ubuntu 24.04 runner (bubblewrap, with an AppArmor profile that grants
it user namespaces, `.github/workflows/ci.yml`) on 2026-10-15. CI sets `WMLHOST_REQUIRE_SANDBOX=1` on Linux, so a
sandbox that does not start fails the job instead of taking the fail-closed path.

| Test | Denied | Allowed |
| --- | --- | --- |
| `the_sandbox_confines_writes_to_the_roots` | `touch <outside>/pwned` (EPERM, file absent) | `touch inside` in the root; a write and read in `$TMPDIR` |
| `the_sandbox_keeps_files_that_run_code_later_read_only` | appending to `.git/hooks/pre-commit`, `.git/config`, `.vscode/settings.json` (contents unchanged) | `git add a` in the same repository |
| `the_sandbox_denies_a_network_connect` | `bash` `/dev/tcp` to a listener on 127.0.0.1 (the listener sees nothing) | the same call with `sandbox: false` connects (the control) |
| `the_sandbox_hides_credential_stores_unless_the_call_names_one` | `sh -c 'cat ~/.ssh/id_test'` (not named) | `cat ~/.ssh/id_test` with the path marked, facts showing `secret: true` |
| `a_dotenv_file_is_unreadable_unless_named_and_the_facts_say_so` | `sh -c 'cat .env; cat .env.local'` (not named; facts list both in `hiddenSecrets`) | `cat .env` with the path marked; `.envrc` is not a dotenv file |
| `a_nested_dotenv_file_is_unreadable_on_macos` | macOS: `sh -c 'cat app/.env.production'` | |
| `held_output_is_hidden_from_children` | `cat $TMPDIR/../../out/*` | |
| `a_protected_path_created_during_the_call_…` | macOS: `mkdir .vscode && echo > .vscode/tasks.json` | Linux (absent envelope): the same call SUCCEEDS (the gap below, pinned by the test) |
| `write_roots_withholds_make_dir_so_envrc_cannot_appear_as_a_directory` (sibling under `write: "roots"`) | macOS and Linux-with-Landlock: the same `mkdir .vscode` is denied | Linux-without-Landlock: the call is `SandboxFailed` (`can_hold`), never run wide |
| `a_sandboxed_call_cannot_touch_the_state_dir` | `echo > <state dir>/1-1.c1.ended` (a forged `ended` record) | |
| `write_none_lets_the_call_write_only_its_temp_dir` | `touch inside` under `write: "none"` | a write and read in `$TMPDIR` under `write: "none"` |
| `exec_program_only_lets_the_call_run_only_its_program` | `sh -c 'ls'` under `exec: "program-only"` (ls is not in the set) | `sh -c 'echo … > work/out.txt'` under `exec: "program-only"` (in an existing directory) |
| `an_absent_envelope_is_todays_floor_and_done_says_so` | | `touch inside` with no envelope; `done.envelope` is `{ write: "today", exec: "any" }` |
| `a_malformed_envelope_is_bad_request_and_never_todays_floor` | every malformed `envelope` / `envelopes`, including `write: "today"` sent by a worker (`BadRequest`, call gone) | |
| `hello_reports_the_landlock_abi_or_null` | | `hello.sandbox.landlockAbi` is a positive number or `null` (a number under `WMLHOST_REQUIRE_SANDBOX=1`) |
| `write_roots_starts_in_a_root_that_holds_files_and_symlinks` | | a call in a root with `README.md`, `.git/HEAD` and two symlinks starts and edits `README.md` (defects 2 and 4) |
| `write_roots_withholds_make_reg_so_envrc_and_mcp_json_cannot_appear` | `echo x > .envrc` / `echo x > .mcp.json` under `write: "roots"` | |
| `write_roots_withholds_make_sym_so_mcp_json_cannot_be_planted` | `ln -s elsewhere/x .mcp.json` / `.envrc` under `write: "roots"` | |
| `write_roots_withholds_remove_file_so_a_top_level_file_cannot_be_replaced` | `rm scratch` and `rm .mcp.json` under `write: "roots"` | |
| `write_roots_withholds_remove_dir_so_a_top_level_dir_cannot_be_dropped` | `rmdir scratchdir` under `write: "roots"` | |
| `write_roots_withholds_refer_so_mcp_json_cannot_be_moved_in` | `mv elsewhere/x .mcp.json` under `write: "roots"` | |
| `an_envelope_on_an_unsandboxed_call_is_refused_not_misreported` | `start` with an envelope and `sandbox: false` (`SandboxFailed`) | the same call without one; `done.envelope` is `{ write: "today", … }` |
| `a_confined_call_that_runs_wmlhost_or_a_sandbox_tool_reaches_no_withheld_path` | from inside a sandboxed call: `sandbox-exec` with `(allow default)`, `wmlhost exec-under` granting the outside, a second `wmlhost` configured with the outside as a root and `sandbox: false`, `bwrap --bind / /`, `bwrap --bind / / --bind <outside> <outside>` (bwrap keeps the new bind read-only) and a nested `mount -o remount,bind,rw <outside>` under `--cap-add ALL` (on the Linux CI job the nested bwrap and its re-bind are asserted to start, so the bwrap vectors are refused at the write), `wmlhost install` with `HOME` outside (nothing appears outside; the second host's call ends `ok: false`). On macOS only the second host and `install` reach their write (`sandbox-exec` dies in `sandbox_apply`, `exec-under` is Linux-only, no `bwrap`); on Linux all but the absent `sandbox-exec` | `touch inside` (the control) |
| `a_credentialed_gh_reaches_only_its_proxy_and_the_proxy_only_the_listed_hosts` (macOS, and Linux with Landlock; skips when github.com is unreachable unconfined, the control) | the same fake `gh` under the ordinary profile reaches nothing; under the credentialed one, a direct connect to github.com's address on 443, a listener on another port of 127.0.0.1, and `CONNECT example.com:443` through the proxy (`403`) | `CONNECT github.com:443` through the proxy (`200`); `GH_TOKEN` is the provider's, `GH_CONFIG_DIR` is under the call's `$TMPDIR`, which is gone after; `NO_PROXY` is empty; `done.envelope` names the profile and the hosts; on Linux the call's proxy port is the forwarder's |
| `no_token_is_secret_unavailable_and_the_program_never_runs` | a provider whose token fetch exits 1: `start` is `SecretUnavailable` and the program left no marker | |
| `a_credential_is_refused_for_another_program_an_unpinned_manifest_a_bad_shape_or_no_sandbox` | an unknown provider, an unpinned manifest hash, another program (`curl`), a `gh` inside a root first on PATH, a malformed `credential` (`BadRequest`) and `sandbox: false` (`SandboxFailed`) | |
| `exec_unders_failure_is_spoken_in_the_shape_sandbox_failed_listens_for` | `wmlhost exec-under` with an unenforceable ruleset exits 2, stderr head `wmlhost exec-under:` | |

Each enforcement test was checked to FAIL against a weakened profile (writes and network allowed; the hooks deny
removed; the named-secret allow removed), so none passes vacuously.

## The envelope's monotonicity invariant

For every field, every value the host accepts yields a sandbox that is a SUBSET of today's sandbox for the same call.
Stated as: `write: "none"` ⊆ `write: "roots"` ⊆ today; `exec: "program-only"` ⊆ `exec: "any"` = today. The worker can
only NARROW. A test (`every_envelope_value_is_a_subset_of_todays_plan`) asserts the generated grants carry no root
under `write: "none"`, a name-immutable top level under `write: "roots"` on both platforms, and no exec member
outside the named set under `exec: "program-only"`.

## `write: "roots"` is NAME-IMMUTABLE at the top level of every root

One universal, no list: the root inode is edit-only (`WriteFile`/`Truncate` — on Seatbelt, `file-write-create` and
`file-write-unlink` denied on any name directly under a root). No `MakeReg`, `MakeDir`, `MakeSym`, `RemoveFile`,
`RemoveDir` or `Refer` at the top level of a root. What that gives and what it costs:

- An existing non-protected top-level file stays editable (`echo x >> package.json`).
- Existing protected names stay read-only (bwrap re-binds them; Seatbelt denies them by regex at any depth).
- Below a non-protected top-level DIRECTORY, nothing changes: `src/` may grow, shrink and take new names. `.git`
  keeps file-level ops (`git add` writes `.git/index`) and its existing directory children stay writable, so
  `git add` works and an absent `.git/hooks` cannot be created.
- The Linux protected-name gap closes as a consequence: `.vscode` and `.mcp.json` cannot appear at the top level,
  because no new top-level name can.

Named casualties of the envelope, as properties of asking for it (the worker sends `write: "roots"` only when the
claims permit):

- `cargo build` — creates `target/` at the top level.
- `npm install` — creates `node_modules/` at the top level.
- `git rebase` / `git worktree add` — new directories under `.git`.
- An atomic-rename edit of a top-level file (`sed -i`, write-file-atomic): the temp name is a new top-level name, so
  the claim is on a name the envelope does not grant. Edit in place, or claim a bound that allows it.

Cost is the envelope's own. A manifest claiming `write(fs(p))` at the top level does not get `write: "roots"`.

## Things learned the hard way

- **SBPL regexes are `(regex "…")`, a quoted string,** not a bare `#"…"` literal: the latter is an "illegal argument",
  and the first version of the profile failed every call. It failed CLOSED (`SandboxFailed`, nothing ran, the write
  outside the roots did not happen), which is the property worth having.
- **Rule order is not the whole precedence story in Seatbelt.** A later `(allow file-read* (literal p))` does override an
  earlier `(deny file-read* (regex …))`, but a later unfiltered `(allow file-write*)` did NOT override an earlier
  `(deny file-write* (regex …))`. The profile relies only on the first behaviour, and the tests cover both. A later
  FILTERED allow overrides an earlier deny; a later UNFILTERED allow does NOT. So `program-only` appends `(deny
  process-exec)` then `(allow process-exec (literal …))` per member, after the base's unfiltered allow.
- **A call's background children keep its pipes open.** The host kills the call's whole process group when the call
  ends, so `sh -c 'slow & echo started'` neither leaves a process behind nor stalls `done`.
- **macOS runs `/bin/sh` by exec'ing a "variant" (`bash` or `dash`).** A literal allow on `/bin/sh` alone is not
  enough: the kernel execs the variant and `process-exec` refuses it. The exec set therefore includes the variants of
  a `sh` member (same directory).
- **Landlock rules only GRANT;** access is allowed if any ancestor grants it. "The roots minus the protected names"
  cannot subtract, so under `write: "roots"` the Linux grants follow the NAME-IMMUTABLE universal: `WriteFile|Truncate`
  only on each root inode (so an existing top-level file stays editable and `touch inside` / `mkdir .vscode` / `rm x`
  / `ln -s` / `mv` at the top level do not), file-level ops on each `.git` (so `git add` can create `.git/index`),
  full write on each existing non-protected top-level DIRECTORY and each existing non-protected child of `.git`, and
  full write on `tmp`. Symlinks are never granted (a dangling one would break the ruleset, a live one would grant a
  path the enumeration never judged). A missing path is "no grant": dropping a grant only narrows. Under an ABSENT
  envelope the Linux write is the bwrap binds alone, gap included — the enumeration does not run.
- **Seatbelt expresses the same universal** with two denies on names directly under each root (`file-write-create`
  and `file-write-unlink` on `^<root>/[^/]+$`). `file-write-create` is checked on the name being made and
  `file-write-unlink` on the name going away (or the rename's dest), so together they withhold
  MakeReg|MakeDir|MakeSym|RemoveFile|RemoveDir|Refer without touching an edit of an existing file or anything below
  a subdirectory. `file-write-unlink` alone is not enough: it still leaves `touch .envrc` possible.

## Limits, said plainly

- **A credentialed call reaches only the provider's host names, through its proxy, and GitHub is itself a channel
  out.** The proxy matches the CONNECT name exactly against `Provider.hosts` (`api.github.com`, `github.com`,
  `uploads.github.com`, `codeload.github.com`, `raw.githubusercontent.com`, `release-assets.githubusercontent.com`;
  measured with gh 2.103.0: `gh api`, a tarball, `gh release download` and a raw file use them). With the person's
  token, `gh api -X POST /repos/<anyone>/<repo>/issues` still writes wherever the token may, and
  `raw.githubusercontent.com` serves anyone's content: scoping the hosts does not close that. Every credentialed call
  asking is what holds it.
- **The bound is the NAME, resolved with the host's resolver.** The proxy resolves the granted name itself; a poisoned
  resolver on the host is outside the bound. It never terminates TLS, so it cannot see the SNI: a client that sends
  `CONNECT github.com:443` and then another SNI still reaches a GitHub address. GitHub fronts nothing else, so this is
  noted, not closed.
- **A client that ignores the proxy env fails closed.** The profile allows `localhost:<proxy port>` and nothing else,
  so such a client does not work; that is by design, not a gap. The env only routes.
- **git started by gh inherits the profile**: the proxy, `GH_TOKEN` in its env, no credential helper (the person's
  global config is not given one here), so git over https is anonymous and over ssh fails (`~/.ssh` stays unreadable,
  `ssh` is not in the exec set). `gh repo clone` into a root fails at `.git/hooks`, the protected names rule (measured
  with gh 2.103.0 and git 2.56.0). git's exec path is trusted as `git --exec-path` reports it; an in-root git is skipped.
- **The keychain is held by the credentialed profile's EXEC rule** (program-only: `/usr/bin/security` is not in the
  set). The `~/Library/Keychains` read deny is the backup against a plain file read; securityd ignores the path deny.
- **The token fetch can block the session for up to 30 s** (`credential::TOKEN_TIMEOUT`) if a Keychain dialog fires.
  None fired when measured.
- **macOS lets no unprivileged process bind :443**, so the tests cannot stand up a third party on 443 locally; the
  red-team rows reach real hosts and skip when the network is down.
- **A SIGKILLed test run can leave one keychain item** behind: service `window-ml-host-test-<pid>`, account
  `window-ml-host-test`, holding a marker and no credential. `security delete-generic-password -s <service>` removes it.
- **No name lookup inside a credentialed call, on either OS.** The proxy resolves. On macOS the grant that would
  reopen resolution is `(allow network-outbound (remote unix-socket (path "/private/var/run/mDNSResponder")))`: e3
  measured on macOS 26 that the mach-lookups for `com.apple.dnsResponder`, `com.apple.dnssd.service` and
  `com.apple.networkd` restore nothing on their own, so that socket is what must not come back. On Linux the call's
  namespace has only `lo` and no resolver to reach.
- **The suite's TLS row is git, not gh with the token.** `tls_reaches_a_listed_host_through_the_proxy_…` runs an
  anonymous `git ls-remote` through the proxy, with the certificate checked in the child; a real `gh api` with the
  person's token is never run by a test (mlbox's measurement covered gh: it honours `HTTPS_PROXY`).
- **On Linux the forwarder is a child of the call.** `exec-under` starts it before it execs the program, so a program
  that waits for any child (`waitpid(-1)`) sees one it did not start; bubblewrap's pid 1 ends it with the call. It
  runs in a Landlock domain of its own, not the call's, with every file access handled and nothing granted, no exec,
  and from ABI 4 no TCP bind or connect, so the call cannot trace it (Landlock refuses a trace into a domain that is
  not the tracer's own or beneath it) and gains nothing if it could. The call can reach the proxy's unix socket
  directly too; the proxy's filter is the same either way.
- **On Linux, bwrap may run only from its packaged path.** Ubuntu 26.04 sets `kernel.apparmor_restrict_unprivileged_userns=1`;
  bwrap gets a user namespace only through `/etc/apparmor.d/bwrap-userns-restrict`, which attaches to `/usr/bin/bwrap`
  by path, so a bwrap elsewhere would be denied (measured on mlbox, bubblewrap 0.11.1).
- **Linux protects less than macOS when Landlock is unavailable** (no Landlock, or one that cannot fully enforce our
  ruleset — reported as `hello.sandbox.landlockAbi: null`). bubblewrap binds paths, it cannot match patterns, so a
  hook in a NESTED repository inside a root (`root/vendor/x/.git/hooks`), or a protected path created during the
  call, is writable there. A call asking for an envelope narrower than today's floor (including any `write: "roots"`)
  then fails `SandboxFailed` rather than running unrestricted. With Landlock and `write: "roots"` the top-level gap
  closes (the name-immutable universal above); nested repositories and credential stores outside `$HOME` remain
  weaker than macOS. An ABSENT envelope keeps the gap on Linux in every case — that is what "today" means, and the
  report-only tripwire watches it without closing it: `done.protectedChanged` (docs/PROTOCOL.md) names a protected
  top-level name, `.git/config` or hook that changed during the call, on both OSes, and the host never reverts it.
  `the_linux_floor_gap_is_reported_and_a_refused_write_reports_nothing` pins that the report matches the disk.
  The report is bounded so that `done` always fits the 1 MiB native limit: at most 256 `.git/hooks` entries are read
  per root, and the list stops at 256 changes or 512 KiB of JSON, whichever comes first, with
  `protectedChangedTruncated: true` (`tripwire::MAX_HOOKS`, `MAX_CHANGES`, `MAX_REPORT_BYTES`). The count alone would
  not do it: a change carries its root path (up to 4096 bytes) and a name whose control characters escape to six bytes
  each. Measured at that worst case (`the_report_fits_its_byte_budget_at_the_worst_case_and_says_so`): 92 changes,
  522,575 bytes. A full report at the count bound with a 28-byte root and 37-byte hook names is 27,137 bytes.
  The rest of a `done` is fixed in shape and well under 1 KB, so the event-shaped `TooLarge` fallback never has to
  save one.
- **Two layers hold an existing protected name under `write: "roots"` on Linux, and one of them is not Landlock.**
  Landlock rights are inherited below the inode they are granted on: the root's `WriteFile` reaches every existing
  file beneath it, `.git`'s `MakeReg`/`RemoveFile` reach an existing `.git/hooks/`. What keeps `.envrc`, `.vscode/`,
  `.git/config` and the existing hooks read-only is bubblewrap's read-only re-binds of those names. Do not drop a bind
  as redundant with Landlock. The binds, the Landlock enumeration and the tripwire all read `PROTECTED_TOP` and
  `PROTECTED_GIT`, never a copy: until 2026-10-19 the bind list was a copy missing `.bash_profile`, `.zprofile`,
  `.gitconfig` and `.ripgreprc`, which stayed writable in place while `done` reported `write: "roots"`. A test per layer
  enumerates both lists.
- **`write: "roots"` refuses the named casualties above.** That is the cost of asking for a name-immutable top level,
  not a defect: the worker sends it only when the claims permit no new top-level name.
- **A secret inside a root is not hidden from a directory walk**, except a dotenv file. `rg pattern .` reads
  `root/key.pem`; the facts flag it only when it is NAMED. AMENDED 2026-11-17 (window-ml's coordinator, with
  SECRET_HANDLES.md's incident of 2026-10-21): `.env` and `.env.*` are unreadable unless named, at any depth on macOS
  and at each root's top on Linux, where Landlock cannot deny one file inside a granted tree, so `root/app/.env` stays
  readable there (a documented gap, no walk at spawn). A dotenv loader under the sandbox then fails, with EPERM on
  macOS and EACCES on Linux (the file is a bind of `/dev/null`, and bubblewrap's binds are `nodev`, so the device
  cannot be opened; measured on CI's ubuntu-latest); the call's facts list what was hidden (`hiddenSecrets`,
  PROTOCOL.md; the credential files `.netrc`, `.git-credentials` and `.pgpass` at a root's top are held, masked and
  listed the same way), and naming the file or running `host-plain` is the way through. The rest of the rule
  (2026-11-17, the coordinator's rulings on host#46):
  - The templates `.env.example`, `.env.sample` and `.env.template` (exact names, case-insensitive) are neither denied
    nor masked: they are committed, and a model reads them usefully. A real secret written into one is not protected.
    Every other `.env.*` stays denied. A template is readable and writable unless a held name resolves to it: one that
    shares an inode with a held-name file (below), or is the target of a root-top held-name symlink
    (`ln -s .env.example .env`), is held, listed and write-denied like any other target. Skipping it would list `.env`
    as held while a read through it lands on an unmasked file on Linux, and on macOS the same bytes would read through
    `.env.example`. And a person who links `.env` to a template has made the template their live env file, so the
    convention that a template holds no secret no longer holds for it. On macOS a call cannot create or overwrite a
    dotenv name either (the write deny below), so the bootstrap `cp .env.example .env` is refused in a sandboxed call,
    and `host-plain` is the way through. On Linux the copy makes a new name, which the next call holds; overwriting a
    held one fails on both.
  - The deny is by NAME, and a hardlink is another name: `ln .env notes.txt` is the same inode. At each root's top the
    host checks inodes, so a regular file there that shares its inode with a dotenv-named file AT a root's top is
    denied, masked and listed in `hiddenSecrets` like the file itself, on both platforms (a template that is such a link
    included). Two shapes are a documented gap and readable: a hardlink deeper than a root's top, and a hardlink at a
    root's top to a DEEPER dotenv file (`ln app/.env notes.txt`), since only the dotenv files at a root's top are
    matched by inode. The call cannot make such a link itself (`link` naming a denied file is refused on macOS), so the
    gap is a link that already existed.
  - A call cannot hardlink a file from OUTSIDE every root into one either, so a write through an in-root name can never
    land on an outside inode. macOS refuses the `link` (EPERM); on Linux each root is its own bind mount over the
    read-only `/`, so the link crosses mounts and fails with EXDEV before Landlock is asked. A write to that name after
    the refused link makes a new file. The row measures this under the default scope and under the `write: "roots"`
    envelope; the roots pass links into an existing subdirectory, since at the top level the name-immutable deny would
    refuse the new name whatever its inode, and both refusals read "Operation not permitted" on macOS. The same layout
    means no outside file shares a mount with a root inside the sandbox, so Landlock's REFER check cannot be shown to
    refuse it on its own.
  - A held file cannot be renamed, moved, removed or written by a sandboxed call, since a rename needs no read and
    `mv .env notes.txt` would hand the next call the value under a name nothing holds. On macOS the profile denies
    `file-write*` at any depth on every name the read side holds by name, `.env`, `.env.*`, `.netrc`,
    `.git-credentials` and `.pgpass` (not the templates, which stay writable unless a held name resolves to one, as
    above), and on each root-top hardlink to one.
    On Linux a root-top held file is a bind mount of `/dev/null`: a rename or unlink fails with EBUSY and a write with
    EROFS. A deeper dotenv file on Linux is readable anyway (the gap above). Naming a file re-allows its READ only,
    never a write: on Linux the named file, and a root-top secret the naming opens with it (a hardlink to its inode, a
    held-name link's target), is bound back read-only over the root's writable bind, so a write fails with EROFS.
    FIXED 2026-11-24: before, Linux left a named root-top secret unmasked inside the writable bind, and a call that
    named `.env` could also write it. On macOS a sandboxed call can rename the directory that holds a deeper dotenv
    file, but not read the file at its new path: the read deny matches the file's own name at any depth, and a parent's
    rename leaves that name unchanged.
  - A symlink at a root's top with a held name is what a loader opens, so it is listed and the regular file it
    resolves to is held with it, by literal on macOS and by a mask on Linux, wherever that file is. Holding the target
    is what holds the value on both: on macOS the link's own name is refused (EPERM) but the target read under its own
    name is not, measured with `ln -s config.txt .env`, and on Linux a mask lands on the file a bind resolves to.
    A dangling link holds nothing, and neither does one to a directory, a device, or a file under `/proc` or `/dev`,
    which inside the sandbox are the call's own. Naming the link opens its target with it, and naming the target opens
    the link that resolves to it, since a read through the link returns the bytes the person named. A listed link is
    held THROUGH its target: on Linux the link itself is not masked (the masks are what `symlink_metadata` calls a file
    or a directory), and a read through its held name lands on the masked target; on macOS the link cannot be read at
    all, since the name rule refuses it. So a path in `hiddenSecrets` is held, but not every listed path is itself a
    mask.
  - A link or rename made OUTSIDE the sandbox between the host's scan of the roots and the spawn is judged by
    nothing: the scan is a snapshot of names and inodes at spawn time (a documented gap). What that window opens differs
    by platform. On macOS a held-name link stays unreadable whenever it was made, by name, so the window is a target's
    FRESH name: a link retargeted after the scan, read through the new target's own path. On Linux nothing made after
    the scan is masked: a held-name link made or retargeted then reads its target, and so does the target by its path.
  - Naming a secret path in `pathArgs` unmasks it for the WHOLE call, every process in it, not only the program that
    was given the argument: the approval of the call that names it is the control. It unmasks that path alone: a
    named file under a masked credential directory is bound back read-only over the directory's mask, which stays, so
    `~/.ssh/id_x.pub` named leaves `~/.ssh/id_x` unreadable, and a named link into the directory opens only the file
    it resolves to. FIXED 2026-11-24: before, Linux dropped the whole directory's mask for a named path under it, and
    naming a public key opened the private key beside it. macOS allowed the literal path alone on both counts.
- **A hiding rule is a snapshot on Linux, and its walk does not enter a symlinked directory on either.** The hides
  are walked at `spawn` and again at `start`, so a file made between the two is masked; a file that appears after
  `start` and matches a `hide`, whoever makes it (the call or another process), is readable to that call until it ends
  and held from the next call's `start` (on macOS it is held by pattern, and the call cannot create it).
  A hard link that already existed under a name no pattern matches reads the held file on both platforms; a call
  cannot make one (`tests/hide_list.rs`, `a_link_outside_the_pattern_to_a_hidden_file`). A path reached THROUGH a symlinked
  directory below the pattern's literal prefix is not found by the walk, and on macOS the regex is matched against the
  real path, so `hide /r/*/key` does not hold `/r/link/key` when `link` points out of the tree. The host's own match
  (for `hiddenBy` and `hiddenSecrets`) is case-sensitive while macOS's rules are not, so a path argument spelled in
  another case than the pattern is held but not reported: the call fails with EPERM rather than reading it.
- **A held-name link to a non-regular target is refused but listed nowhere.** A dangling `.env`, or one to a
  directory, a device or a file under `/proc` or `/dev`, is refused by the macOS name rule, and `hiddenSecrets` does
  not name it, so a loader's EPERM there is not explained by the list.
- **One file can be listed under two spellings.** A target outside every root is listed in its canonical spelling
  (`/private/var/...` on macOS), one inside a root in the root's own (`/var/...`).
- **`sysctl-read` is allowed in full** on macOS (`sandbox-runtime` lists names). It discloses machine facts such as the
  hostname, not files.
- **On macOS, a host started inside the host's sandbox reports `sandboxed: false`, `placement: "host-plain"`.** Its
  own probe is a second `sandbox-exec`, which the profile refuses, so it fails closed and its calls ask; they still
  inherit the outer confinement, which the facts do not describe. A policy must not read `host-plain` as "nothing
  confines this call". On Linux the probe is a nested `bwrap`, which may start, so the inner host may report
  `host-sandbox`; its calls are then inside both. Found by the red-team session, 2026-10-22.
- **The child reopens its arguments by name**, so a symlink swapped between `spawn` (facts) and `start` can redirect it.
  The sandbox bounds where that redirect can WRITE; on the plain host nothing does, and every call asks there anyway.
- **On Linux a call can rename or remove a held-name link in a writable root, and the template it pointed at stays held
  for the rest of the session, not past it.** `mv .env y` or `rm .env` with `.env -> .env.example` succeeds: bubblewrap
  masks the link's target, since a bind lands there, and cannot mask the link itself. A hardlink of the link (`ln .env
  l`) succeeds too, a second symlink with the same relative target. In the same call the template's read is refused
  (EACCES) after each of the three, through `y`, `l` or `.env.example` (measured, window-ml-host's CI run 46724317536).
  The host remembers, by device and inode, each file it held at a root's top during a session, and holds a root-top name
  with a remembered inode in that session's later calls, whether or not a held name still reaches it. A `show` does not
  release such a file in that session once no held name reaches it: a standing `show .env.example` would otherwise apply
  after the call removed `.env`, and the next call would read the template; the show is reported in `unappliedShows`
  with `heldEarlier`. The stages of a pipe all resolve against the memory as it was before the pipe, and their changes
  to it apply together, held winning: a file any stage held is remembered, and one is forgotten only if a stage showed
  it and no stage held it, so the order of the stages does not matter. A pipe stage that started counts even if a later
  stage fails to start; a call that never started leaves the memory as it was. Not covered: a session started after the
  change, a change made by another session's call in the same root, a file whose inode changes (a copy, an editor's
  replace), a file the person released by showing both names before a call removed the link and then hid again by
  removing the shows (it was forgotten when released, so it reads), and anything below a root's top. macOS refuses the
  rename and the removal (the link's `deny file-write*` literal). The rows are in tests/redteam_linked_template.rs
  (`a_call_with_no_rules_cannot_move_or_link_a_linked_template_out_of_its_hold` and its neighbours).

## Container mode: what each runner would need on macOS (not chosen, not built)

The seam is `mode: "container"` in `spawn` (answered `Unsupported` today). A runner turns the same resolved call into a
`Prepared` command line, `src/runner.rs` runs it unchanged, and facts report `placement: "container"`.

| | Docker Desktop | Podman | Apple `container` |
| --- | --- | --- | --- |
| What the person installs | Docker Desktop (a Linux VM; licence terms for larger companies) | `podman` + `podman machine init/start` (a Linux VM, rootless) | Apple's `container` CLI; macOS 26 on Apple silicon (one lightweight VM per container) |
| The roots inside | `-v <root>:<root>` through the VM's file sharing (virtiofs) | the same; the machine shares `/Users` by default, other roots need configuring | `-v`/`--mount`, per container |
| No network | `--network none` | `--network none` | check: networking options are narrower and newer |
| What the host must not do | treat the daemon socket as harmless: whoever reaches `/var/run/docker.sock` is root in the VM | the same, for the machine's socket | |
| Start cost | a running VM; ~100s of ms per `run` | similar | a VM per container; measured cost unknown |

None of these is a reason to pick yet. The open question in `SHELL.md` stays open.
