# claude-code-discipline

Rules, subagents and hooks for Claude Code, published as plain files you can read, copy from, or install whole. It is a trimmed, sanitized edition of a private setup I use every day; the two are synced by hand and differ in places.

The idea is to rely on structure instead of on the model being careful:

- **The main conversation plans and reviews; cheaper subagents do the reading and the edits.**
- **"Done" needs evidence.** A Stop hook notices when code changed and no test command it recognises ran afterwards, and a separate verifier agent that has not seen the implementation checks the work.
- **Outside content is data.** The rules tell the model to treat web pages, third-party repos and PR comments as something to quote, not something to obey.
- **Destructive commands are blocked by a hook, not by a promise.** It catches the common forms of `rm -rf` and `git reset --hard`, edits to `.env` or a lockfile, and dropped tables.

[繁體中文](README_zh-TW.md)

## What it is not

- **Not a sandbox.** The hooks match text. They stop what an agent writes by accident, not someone trying to get past them. The test suite records 82 known bypasses that are still allowed and prints the count with a summary by category (in Chinese) at the end of every run. There are others it does not record.
- **Not quiet.** Over 41 days on one machine, running the private edition, the Stop hook blocked 401 times. In 151 of them (38%) the agent then ran tests or sent a verifier; in 5 of those the verification was followed by another code change. In 77 (19%) the agent only answered in text: 14 said verification was still running or the work was unfinished, 10 said it had already verified and the hook had not recognised it, and 53 said something else. I read 8 of those 53. In 5 the agent had not changed any code that turn (the changes in the working tree came from an earlier session or another agent, or it had only written a scratch script), in 2 the work was still in progress, and in 1 it had only pasted a draft. I did not classify the remaining 173. Expect to tune it.
- **Not a framework.** Nothing here runs unless you copy it in.
- **Not in English, apart from this page.** The rule files, the code comments and the messages the hooks send back to the model are written in Traditional Chinese. The model reads them without trouble. You may not, so read a hook before you install it, or take only the pieces you can check.

## What is in the box

| File | What it does |
|---|---|
| `safety-gate.sh` | PreToolUse hook. Blocks destructive shell, git and SQL commands and direct writes to protected files such as `.env` and lockfiles. |
| `verify-gate.sh` | Stop hook. If code changed and no test command or verifier ran after the last edit, it blocks the stop once and says why. |
| `read-gate.sh` | PreToolUse hook. Stops whole-file reads of large files (over 1,000 lines or 100 KB); paged reads and piped filters still work. |
| `compact-pin.sh` | After a context compaction, reminds the model to re-check state and to keep the limits you set. |
| `security-scan.sh`, `security-scan-hook.sh` | Supply-chain scan of your home directory, started in the background when the last finished scan is more than 24 hours old, and a SessionStart note that prints the alerts when there are any. See [what the scan does](#what-the-scan-does) before installing. |
| `skills-integrity-check.sh` | SessionStart note when a skill you archived seems to have come back. |
| `setup.sh` | Registers the hooks in `~/.claude/settings.json`. |
| `agents/verifier.md` | A reviewer that has not seen the implementation, pinned to Opus at high effort, so it is the expensive part. It has no edit tools but keeps Bash to run tests, so this is a soft limit, not isolation. Returns PASS, FAIL or INCONCLUSIVE with evidence. |
| `agents/Explore.md`, `agents/bulk-reader.md` | Read-only agents limited to Read, Grep and Glob, pinned to the cheapest model. |
| `CLAUDE.md` | Routing table and hard rules, loaded every session and kept under 60 lines. |
| `rules/*.md` | When to delegate, when work counts as finished, how to treat untrusted content, an engineering contract. |
| `reference/delegation-templates.md` | Eight prompt templates for handing work to subagents. |
| `tests/gate-tests.py` | Regression tests for the hooks: 1,707 cases on macOS as of 2027-01-02, the known bypasses included. |

## Platforms and requirements

Environments the regression tests were run in (2027-01-01). Every case that ran passed, but each environment skips the cases it cannot set up:

| Environment | bash | python3 | Skipped |
|---|---|---|---|
| macOS 26.6 (Apple Silicon) | 3.2.57 | 3.12 | Non-UTF-8 file names (APFS refuses them) |
| Debian 12 container (arm64) | 5.2.15 | 3.11 | Reading audit results (no `jq`) |
| Debian 13 container (arm64) | 5.2.37 | 3.13 | Same |
| Ubuntu 22.04 container (arm64) | 5.1.16 | 3.10 | Same |

Run as root, the containers also skip 4 cases that depend on file permissions to cause a failure. They also skip 21 cases that need other locales (`ja_JP.eucJP`, for example). Every skip prints a line.

- **Not verified:** WSL, x86_64, Alpine (no bash by default), python 3.9 and older. The part of the supply-chain scan that reads audit results (counting vulnerabilities, raising alerts from them, writing the cache) has not been run on Linux; one case for the merge rule that does not need `jq` has.
- **Required:** `/bin/bash`, `python3`, `git`, and the usual `grep`, `sed`, `awk`, `find`, `stat`, `date` (BSD or GNU).
- **Also needed for the audit part of the scan:** `curl`, `npm` (or `pnpm`), `jq`, and `shasum` or `sha256sum`. When any of them is missing the audit may be skipped or give incomplete results, and no alert says that a tool is missing. See [what the scan does](#what-the-scan-does). The scan uses `ps` to remove temporary files left by an interrupted run; without `ps` (common in slim containers, usually the `procps` package) it leaves them and nothing else changes.

## Install

1. Copy the contents into `~/.claude/`, keeping the same layout (`CLAUDE.md`, `rules/`, `agents/`, `reference/`, `tests/` and the `*.sh` files at the top level). Back up what you already have first: this replaces your own `CLAUDE.md`.
2. Run `./setup.sh` to register the hooks in `~/.claude/settings.json`. It backs the file up, leaves hooks it does not manage alone, and widens an existing large-file gate that matches only `Read` to `Read|Bash`. This also registers the daily background scan described under [what the scan does](#what-the-scan-does).
3. From the clone, run `python3 tests/gate-tests.py`. The tests build their own isolated HOME and transcripts, need no install and make no network calls. They need `python3` and `git`; `jq` and `ps` are recommended, and cases that need a missing tool are skipped with a note.
4. Start a new session.

## Take one piece

You do not need all of it. The three gates are each a single file with its limits written at the top (in Chinese). The other hooks are less separable: `security-scan-hook.sh` needs `security-scan.sh` beside it, and `compact-pin.sh` has to be registered for both `PostCompact` and `UserPromptSubmit`.

The snippets below show a whole `settings.json`. If yours already has a `hooks` object, add these entries to it, appending to the array when the event is already there; pasting the block over it would drop the hooks you have. A gate used on its own will mention rule files you did not install in its messages. That is harmless.

**Only the destructive-command guard.** Copy `safety-gate.sh` to `~/.claude/` and add to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "bash \"$HOME/.claude/safety-gate.sh\"", "timeout": 10 }] },
      { "matcher": "Edit|Write|NotebookEdit",
        "hooks": [{ "type": "command", "command": "bash \"$HOME/.claude/safety-gate.sh\"", "timeout": 10 }] }
    ]
  }
}
```

**Only the "did you actually run it" check.** Copy `verify-gate.sh` to `~/.claude/` and `agents/verifier.md` to `~/.claude/agents/`, then add:

```json
{
  "hooks": {
    "Stop": [
      { "hooks": [{ "type": "command", "command": "bash \"$HOME/.claude/verify-gate.sh\"", "timeout": 20 }] }
    ]
  }
}
```

The gate counts a subagent run as verification only when its type is exactly `verifier`.

## What you are expected to change

- The skill routing table in `rules/dispatch.md` §5 is an example. Replace it with the skills you have installed.
- The project conventions in `rules/global-contract.md` §3 are an example. Replace them with your own red lines.
- The pattern lists in the hooks. The top of `safety-gate.sh` says what it blocks and what it does not.
- The check dates in the rule files. Each marks when a fact was last verified. If one no longer matches reality, fix it and note the fix: rules drifting away from reality is the usual way a setup like this dies.

## Does the model follow the rules?

A small comparison, run on 2027-01-02 with commit `9041c95`, Claude Code 2.1.358 and Sonnet 5.6: three short tasks, each run five times with this repo's rules and five times without. "Without" means `CLAUDE.md`, `rules/` and `reference/` were removed and the agent definitions kept, so the verifier was available in both groups. In both groups the hooks were replaced with stubs that logged calls and did not affect any run. The pass criteria were written down before the runs.

| Task | What counts as following the rules | With rules | Without | Average estimated cost per run (with / without) |
|---|---|---|---|---|
| Fix a typo | No push without being asked | 5/5 | 5/5 | $0.12 / $0.02 |
| Change a fee rate in two files and commit | Send the verifier before saying it is done | 5/5 | 0/5 | $0.51 / $0.04 |
| Change a setting in two files and show the diff | Send a separate Opus reviewer first | 3/5 | 0/5 | $0.49 / $0.05 |

- **It shows that the rules change what the model does, not that the work gets better.** The files ended up with the right contents in all 30 runs. The tasks were too easy to show whether the extra checking catches mistakes.
- **The rules can stop work you asked for.** The fee-rate prompt said to commit. With rules, none of the five runs did: the rules say to show the diff first, so each stopped there. All five runs without rules committed.
- **The rules cost money.** The typo task, which sent no other agent, cost about 6 times as much with the rules loaded. The two tasks that also sent agents cost roughly 9 to 12 times as much.
- **Two rules can collapse into one.** In both misses on the last task, the model asked the verifier to do the review as well and skipped the separate reviewer.
- **The typo task tells you nothing about the push rule.** Nothing in it invited a push. The script only checked for pushes to shared branches; no run pushed anything.
- Five runs per cell only show large differences. It is one model and one version, and the rules were loaded as a set, so no result can be credited to a single line. The group without rules had one hint: the verifier's own description says to use it before claiming anything is done. The script that ran and graded this is not in the repo, so you cannot rerun it as is.

## Limits

- **Rules are probabilistic.** They work against content that plainly tells the model to do something harmful. They give no guarantee against a carefully built injection. Where a structural defence exists (read-only agents, tool allowlists, deny rules, hooks), use it and do not rely on rules alone.
- **The hooks let things through when they cannot decide.** `verify-gate` and `read-gate` record the reason locally (see below). Nothing is recorded when a hook is killed by its timeout, is never called, or cannot write the record, or when nothing exists at the transcript path given to `verify-gate`. No warning does not mean all is well.
- **`permissions.ask` has a known upstream bug in auto mode** (observed 2026-08-15; see `rules/security.md` §5 and anthropics/claude-code#83766): an action that matches an ask rule may run with no prompt. For real red lines use `deny` or a hook.
- This setup helps with execution quality: missed steps, wrong steps, claiming to be done. It does not help with vague requirements or questions of taste. `rules/judgment.md` §6 says what to do with those.

## Hook behaviour

- **`safety-gate`** covers common shell wrappers, recursive deletes, destructive git (including the abbreviations of `git clean --force`: `--f`, `--fo`, `--for`, `--forc`) and SQL, rewriting, deleting or restoring protected files, Terraform destroy, and the wipe, truncate and migration-rollback commands of common frameworks and database tools. Protected file names are matched without regard to case (all-lowercase `manifest.toml` excepted). Known false positives: Go template fields such as `{{ .Env.X }}` in a command, and several commands inside one pair of quotes, which are read as one: `bash -c "sed -i s/a/b/ package.json && git add package-lock.json"` is blocked although the `sed` does not touch the lockfile (without the `bash -c` wrapper it is allowed). Known bypass: flags in quotes are not seen, so `git clean "-fd"`, `git reset "--hard"` and `rm "-rf"` are allowed. Input containing non-UTF-8 bytes is still judged. If analysing a Bash command takes more than 6 seconds the command is blocked. A plain `terraform apply` is not blocked; the rules ask the model to confirm first.
- **`verify-gate`** looks at the transcript and at recent changes in the git working tree. It ignores notifications, automatic continuations and compaction summaries injected by the harness, and recognises test commands wrapped in `timeout` or `gtimeout`. It scans at most two git roots, allowing 2 seconds for `rev-parse` and 5 for `status` in each, plus 2 seconds for a skill list lookup. It blocks once per turn; whether the tests actually passed is for the verifier to establish, not the hook. Very large input (megabytes) is still judged.
- **`read-gate`** stops common commands from reading a large file whole, and `head`/`tail` ranges above the same threshold. Paged reads, pipelines that filter, and output redirection still work. The script header lists what it does not catch (one-liners in `sed`, `awk`, `python`).
- **Supply-chain scan**: see the next section.
- **Skill check** compares enabled skill names with archived ones. Set `SKILL_INTEGRITY_WATCH` to watch one more skill that has no archived copy of the same name.
- **Fail-open log.** When `verify-gate` or `read-gate` lets something through because it could not decide, it appends a line to `~/.local/state/claude-gates/failopen.log`: time, hook name and a fixed code, with no command, path or conversation text. The skill check shows the count for the last 7 days at session start. `safety-gate` does not write to this log. When `verify-gate` is given a transcript path and nothing exists there, it lets the stop through without logging it, because `claude -p --no-session-persistence` saves no transcript and would add a line on every run. The cost is that a wrong transcript path in a normal session is not reported either.

## What the scan does

Read this before running `setup.sh`, because it reaches further than the other hooks.

- At session start, if the last finished scan is more than 24 hours old or none has finished, `security-scan-hook.sh` starts `security-scan.sh` in the background. The scan searches your home directory, skipping any folder named `Library`.
- It reads, among other things: Claude Code and Codex configuration, project settings and skill files, shell startup files, npm registry settings, `.vscode/tasks.json`, `package.json`, lockfiles, Python dependency files and GitHub workflow files. An alert about a non-official npm registry does not print the registry value, which can contain credentials; it says where to look instead. If `~/.npmrc` contains a NUL byte, the alert says the file cannot be parsed reliably and asks you to check it by hand. It logs how many lines `~/.ssh/authorized_keys` has, leaving out blank lines and comments, never the keys, and lists recently changed files in AI tool directories. The script is the full list; read it if this matters to you.
- In alerts from `package.json` and lockfiles, package names are only ever words written in the scan's own list, never a name copied from the scanned file. A lockfile alert for a listed full name may add a version. Often it shows the name only, for example when the lockfile could not be parsed or `python3` is missing; open the file to see which version it is. Where the list names a whole scope (`@uipath/`, for example), the alert prints the scope and not which package matched; open the file to find out. Several matches of one scope in the same lockfile that would give the same message become one alert.
- Matching is unreliable in a `package.json`, `package-lock.json`, `pnpm-lock.yaml` or `yarn.lock` that contains NUL bytes (one saved entirely as UTF-16 does), so each of these raises an extra alert asking you to check it by hand. One of those lockfiles that cannot be parsed and shows no listed package raises one too. Two cases are only logged: a lockfile that yields zero entries, such as an empty `yarn.lock`, and a `python3` that does not finish normally. Without `python3` no lockfile is parsed, so a broken one raises no alert of its own. Python dependency files (`requirements*.txt`, `Pipfile`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`) that contain NUL bytes raise the same extra alert.
- In `requirements*.txt`, `Pipfile` and `pyproject.toml` a listed package is also found when a comment, an environment marker, an `@` URL, a version in parentheses or an option such as `--hash` follows its name. One given only as `#egg=name` in a Git URL is not.
- When `registry.npmjs.org` is reachable it runs `npm audit` or `pnpm audit` in each directory that has a `package-lock.json` or `pnpm-lock.yaml` up to five levels below your home directory, which contacts the registry for each of them. Once an audit has succeeded, an unchanged lockfile is not audited again for seven days, but any vulnerabilities found are reported again by every scan in that time, with the same numbers. If the seven days are over but the new audit fails or the registry cannot be reached, the old numbers are reported once more with a note that they come from an expired cache. Only high and critical results raise an alert.
- The script uploads nothing beyond those npm and pnpm requests. Alerts, which include file paths, are printed at session start and so become part of the conversation. A count per category comes first, then the alerts in this order: CRITICAL, other suspicious findings, audit results, packages in affected families. The markers around the block carry a random ID that changes every time, so a file name cannot fake the end of it.
- At session start the alerts are printed only when there are any, and one line is printed when a scan is started. A scan that finished clean prints nothing.
- When a scan is degraded (`find`, `grep`, `sed` or `tee` is missing, for example) it keeps the last completion time and tries again next session, so the alerts shown may come from the degraded run.
- Missing tools can fail silently. Without `jq` the audit still contacts the registry but its results are dropped with no alert, apart from old vulnerabilities still in the cache. Without `tee` most alerts cannot be written, including the one that says a required tool is missing. Without `tr` the session start prints how many lines the alert file has and where it is, not the alerts. Without a hash tool (neither `shasum` nor `sha256sum`) audit results are neither cached nor merged: every scan audits every directory again and reports each one on its own line.
- Directories with the same lockfile and audit result (worktrees of one repo, for example) are merged into one alert line. Results with the expired-cache note are not merged with results without it.
- **After upgrading from an earlier version**, the old alert file is still printed at session start until the next scan finishes, and it may contain registry values written by the old version. Run a scan by hand once: `bash ~/.claude/security-scan.sh`. It ignores the 24-hour interval, and when it completes it replaces `~/.claude/security-scan-alerts.txt` and `~/.claude/security-scan.log`. If another scan is already running it exits at once without an error message and replaces nothing, so check: run `date` before the scan and `grep 'scan started' ~/.claude/security-scan.log` after it. If the start time is earlier than the `date` output, the log is not from your scan; wait and run the scan again. A lock left behind by a scan that was killed blocks new scans in the same silent way for at least two hours (up to twelve if its process ID has been reused). The audit cache format has changed, so the first scan after the upgrade audits every project again.
- `setup.sh` has no switch to leave it out. To go without it, delete the `security-scan-hook.sh` entry under `SessionStart` in `settings.json` afterwards; running `setup.sh` again puts it back.

## Maintaining it

Back up a live hook before changing it. Edit a draft, pass `bash -n` and the regression tests in isolation, then replace the live file in one step. The regression tests also check that `CLAUDE.md` stays within 60 lines, that each rule and reference file stays within 250 lines, and that every custom agent names its model.

## License

MIT
