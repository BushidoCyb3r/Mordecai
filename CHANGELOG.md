# Changelog

What changed in each release of Mordecai. Every pull request adds its change under **Unreleased**; a release renames
that section to its version and date (see *Making a release* in the README). The dashboard's status bar and Settings
page show the build that is running.

## [Unreleased]

## [0.6.1] - 2026-12-23

### Changed
- `mactime` always needs approval, even with an older local policy. Options of `mactime` and the EZ tools that start programs or write files
  outside the artifacts folder are refused.
- Path arguments to `local_run` and extra arguments to Volatility and the EZ tools are limited to evidence and case artifacts.
- The approval window shows first what will run: every argument in full, with hidden characters made visible. The
  agent's own words are marked as such. The command line shows the same.
- An import of a rules bundle takes only sets that this host's `config/rules.yaml` lists. An import of programs needs
  the SHA-256 that `bundle` printed (`--sha256`).
- `${VAR:-default}` in the settings also uses the default when the variable is empty.
- In reports, an agent's own notes and messages no longer count as evidence.
- API descriptions with YAML merge keys (`<<`), or that are very large once written out, are refused with the reason.

### Fixed
- `local_run` checks recognized output files and folders before starting a program. It refuses existing
  destinations and coordinates concurrent writers in the same case.
- After a restart, a saved approval applies only to the same operation and arguments. Invalid calls stay refused.
- When an older run has repeated call IDs, results with unique IDs are kept on resume.
- The approval window keeps large numbers exact. An open subagent thread shows approvals as they arrive and clear.
- A vault retry preserves files left by an interrupted save, checks that stored copies are regular files
  and refuses linked collection folders or bookkeeping files.
- Report checks distinguish similar identifiers, use result text for counts and warn when a finding's evidence is blank.
- The dashboard and report tools skip links and special files when selecting reports and comparing edits.
- A failed replacement keeps the current report or plan and its edit history even on disks without hard links.
- Unknown arguments are refused unless a tool explicitly accepts extra arguments. Local tools that accept
  arbitrary arguments keep working with an empty schema for those values.
- A value of the wrong type from a model (a number for text, one value for a list) is converted when it is clear, and
  refused otherwise. Cases that such a value had broken open again.
- An approved action that was cut off by a crash says so when it comes up for approval again: it may already have run.
- Results, approvals and "Waiting for your approval" appear at the right call and the right subagent, also when one tool
  runs several times at once. Two calls with the same id in one step both run.
- A page that fell behind reconnects by itself. Before, it could stop showing approvals until it was reloaded.
- The open case panel shows new findings during a run. A redraw keeps your focus, your unsent verdict note and your place,
  and nothing moves while the mouse is on one of its buttons.
- When one of several calls at once fails, the others are stopped too, and Stop keeps working.
- Text that is not valid UTF-8 (a file name in evidence, for example) no longer breaks a conversation or the page.
- Evidence checks flag ambiguous file names when a written-out byte and a literal name look the same.
- Two collected files whose names differ only in special characters are both kept in the vault.
- Velociraptor downloads look beyond the first 1,000 files, up to 100,000 uploads and the configured size limit.
  The answer starts with how many files there
  are, how many are stored and which have a problem. Other Velociraptor answers say when there are more rows.
- The evidence list shows collected files named `README.txt` or `MANIFEST.jsonl`. It leaves out only Mordecai's own.
- Evidence readers skip named pipes. Onboarded tools' output readers skip links that lead outside the output folder.
- Small files made to slow Mordecai down (network maps, API descriptions, reports) no longer freeze the dashboard.
- A line break in a memory, note or record no longer makes the rest of its text look like a separate, approved entry.
- Only rule files in the configured YARA rules folder can include other files.
- A full disk no longer empties a report or plan that is being saved, and a failed skill proposal no longer locks the memory.
- The sign-in limit and the audit log use the address of the connection, not one the request claims.
- Numbered steps keep counting after sub-bullets, on the page and in Word files.
- Steps numbered "1.1", "1.2" each start on their own line, on the page and in Word files. They ran together before.
- Memory reviews check the version the analyst saw, including edits and bulk approvals. The command line asks
  for confirmation before promotion. Verdict lessons stay linked to their findings after edits.
- A conversation shares its approval gate across sessions and refuses concurrent runs. Switching cases rejects
  writes from the previous case. Interrupted answers keep their earlier fragments,
  also in the feed.
- Report approval covers a specific draft and its contents. Final checks use the original verification date.
- Scan approvals show resolved addresses. Changed addresses require fresh approval, and simultaneous scans keep
  separate output files. Only names the scope lists are looked up before the approval. `curl` commands that reach a
  host the URL does not name (`http:///host`, `http:/host`, `--resolve`, `--connect-to`) are refused, and so are targets
  the check cannot read: `{a,b}`, `%41`, open ranges (`10.0.0.-`), a value stuck to a `curl` option (`-x10.0.0.9`).
  `curl` no longer follows redirects (`-L`), which can lead out of the scope.
- A conversation stays usable after a run whose end could not be saved, or whose process number another program has now.
- Partial searches and oversized output are flagged. Concurrent downloads keep staging files separate from evidence.
- Automatic case and memory context is redacted before it reaches a model, including during retrospectives.
- `local_strings` with a filter searches the whole file. It searched only the first 5 MB of strings and dropped the
  notice that the output was cut.
- `local_tshark` searches the whole capture: `max_packets` limits the matches shown, not the packets read.
- An interrupted Velociraptor download is no longer taken for the complete file on the next try: a file gets its name
  only when its size is right (until then it stays in a hidden folder). An incomplete copy already in the vault is reported.
- Filtered Velociraptor results say when only the first rows were searched.
- Hashing large evidence no longer freezes the dashboard, and a program's huge output no longer fills the memory.
- A vulnerability scan that times out keeps what it found until then.
- `vuln_run` finds the real host in addresses written with a user name (`http://10.0.0.5:80@other.example/`) or without
  `http://` (`other.example/path`), and refuses curl's changing options when they are joined (`-sXDELETE`, `-dx=1`)
  or shortened (`--upl`).
- A scanned range that contains a protected asset is marked PROTECTED ASSET and always needs approval. While an asset is
  protected by name (`dc01*`), every range is marked, because nothing tells which address the name has.
- Only a person's denial is learned. A timeout or an automatic denial is recorded as decided by nobody.
- Each denial keeps its own reason, and changing a finding's verdict retires what the earlier
  verdict taught.
- The dashboard and the command line can work on the same case at once: neither overwrites what the other saved,
  and each sees the other's changes.
- Switching to a case that cannot be opened leaves the dashboard on the current case, still working.
- An answer cut off at the model's output limit is continued, and marked when it is still not complete. A reply whose
  connection dropped is asked for again.
- A connector that is down no longer ends the run when a target's name is looked up. With protected assets set, a target
  that cannot be looked up needs approval.
- A server that answers "try again later" with a date no longer causes an error.
- The training export rates each conversation by its own rating, not by the last rating of the session.
- Text made to slow down credential redaction (a header followed by thousands of spaces, unfinished keys or tokens)
  no longer freezes the dashboard.
- A Security Onion or Elastic search that could read only part of the data (a shard down, or a query some indices cannot
  parse) is refused with the reason. It used to answer with counts that were too low, often 0.
- Indicator lookups (Security Onion, Elastic, Splunk, MISP, OpenCTI) and new MISP events refuse a list that is too long.
  They used to drop the extra values without a word.
- `local_yara_scan` runs every rule file, not only the first 500.
- ES|QL answers and MemProcFS output say when something is not shown, and MemProcFS lists are no longer cut at 60 KB.
- A memory that changed after the analyst opened it is not approved until it is read again. `mordecai memory promote` shows
  the text it approves. Approving a memory retires the approved one with the same kind and title.
- An agent's memory no longer overwrites another case's unreviewed memory with the same title.
- In reports, `[NOW]` supports only the report's own date and a time within an hour of it, not any clock time.
- `report_finalize` refuses a draft that still has blocking problems.
- While the dashboard moves to another case, new messages and changes are refused, so nothing runs in the old case.
- A server's "try again later" is followed for a minute at most.
- The command line removes control characters from text by agents and from data, so a log line cannot drive the terminal.

## [0.6.0] - 2026-12-22

### Changed
- The Claude profiles now use Claude Opus 5.6 and Claude Sonnet 5.6. Opus 5.6 requires 30-day data retention.
- The ChatGPT profiles are now GPT-6.3 Astra, GPT-6.2 Sol and GPT-6 Luna.
- The model picker always shows its five sections (organizational gateway, Claude, ChatGPT, Gemini, Local) and lists
  only the models that are set up. Settings lists the others with what they still need.
- The Ollama, vLLM and llama.cpp profiles count as set up only once `OLLAMA_MODEL`, `VLLM_MODEL` or `LLAMACPP_URL` is
  set in `config/.env`.

### Added
- Gemini profiles (Carbon, Neon and Helium) with `GEMINI_API_KEY`. An operation another model started can be resumed on them.
- The `openai_responses` provider: OpenAI's Responses API, with nothing stored at OpenAI.

### Fixed
- The ChatGPT profiles could not call tools: OpenAI refuses tools with reasoning over Chat Completions.
- A long operation on Claude could stop with "bound to a different conversation" after an older subagent report was
  shortened in Mordecai's context.

## [0.5.2] - 2026-12-22

### Changed
- Plans and reports have four buttons: **Open**, **View**, **.docx** and copy path. A file name in a reply opens the
  viewer.

### Removed
- The menu next to **Open**, the separate **Download** button, and the `dashboard.editors.links` and
  `dashboard.editors.vscode_remote` settings. **Open** already downloads the file when your browser is not on the
  dashboard's host.

## [0.5.1] - 2026-12-22

### Added
- When you send the first message in a new conversation, the flask tips and pours a glowing drop.
  The liquid and glow stay visible throughout the pour in WebKit.
  The message goes out immediately. The one-second animation respects your reduced-motion setting.

## [0.5.0] - 2026-12-22

### Added
- **Dashboard**. The new conversation screen centers the message box below the glowing flask.
  Choose Triage alerts, Hunt threats, Analyze evidence or Draft a report, or open the full Playbook menu.
- **Replies**. Copy a finished reply or expand **Show data** under a time chart to see its original table.
- **Compact context**: click the context meter in the dashboard's status bar (also in the conversation menu and Ctrl K),
  or type `/compact` in the terminal, to shorten Mordecai's context now, with an optional note on what to keep. During a
  run it waits for the current step to end. The feed shows the notes that replaced the older messages.

### Changed
- Conversations are grouped by day in a collapsible sidebar. On smaller screens, navigation and the case panel
  open as drawers. The case panel starts closed unless you previously chose to keep it open on desktop.
- Compacting a context keeps the requests word for word, also after several compactions and a resume, and reads the
  findings, indicators and subagent tasks from the case again instead of trusting the model's memory of them.
- The model that writes the notes now sees the queries, not only the tool names, and the start and end of long results.
- The notes come back marked as untrusted data, not as a message from the analyst.
- Tool definitions count toward the context's size, so a small model compacts before it reaches its real limit.
- After compacting, an agent waits until its context has grown again, so a small context is not compacted at every step.

### Fixed
- An empty, refused, repeating or failed summary replaced the older messages, or ended the run. It is asked for once more;
  if that fails too, nothing is removed and the feed says why.
- Compacting after a step with very large results could separate them from their calls, which model servers can refuse.
  Results larger than the model's context are now shortened to fit, and the whole result is saved in the case artifacts.

## [0.4.4] - 2026-12-21

### Fixed
- Dashboard: an approval request could disappear from the page while it was still waiting (its card said "No longer
  pending"), when it arrived during a status refresh. Reloading the page brought it back.
- Dashboard: the sidebar, your messages, Settings and the approval window show the name you signed in with, not the
  configured operator. The Audit log page's **By** column shows who did each thing, where that was recorded.
- Audit log: approvals and denials, finding verdicts, ratings, model switches, opened files and conversation deletions
  made in the dashboard now record the signed-in user (`by`); before, they named only the configured operator.
- Stopping the dashboard with a page open waited 3 seconds and left a `CancelledError` traceback in `run/dashboard.log`.
  It now ends the pages' live connections itself.

## [0.4.3] - 2026-12-21

### Changed
- Dashboard: a streamed reply flows in evenly and only its unfinished end is redrawn, so long replies stay smooth.
- Dashboard: your message appears as soon as you send it. If the server refuses it, its text returns to the message box.
- Dashboard: scrolling up during a reply, by any amount, stops the feed from following it until you return to the end.

### Fixed
- Dashboard: reloading the page during a reply showed none of its text until it was finished.
- Dashboard: a conversation with long replies opened above its end instead of at it.
- Dashboard: opening a step or the work list keeps the row you clicked in place.

## [0.4.2] - 2026-12-20

### Added
- Settings page: **Model safety test** runs the prompt-injection checks of `mordecai redteam` on a model, shows each
  result as it finishes, and keeps the last full result of every model.

## [0.4.1] - 2026-12-18

### Added
- Settings page: **Subagents at once** (1 to 8). It applies at once, also during a run, and is kept for the next start.
- Dashboard: subagents beyond that number show as waiting their turn, with their place in line, and start in order.

### Fixed
- Dashboard: a subagent waiting for a slot was shown as running, with its clock started. Stopping one now ends it at
  once instead of when its turn came.
- `local-tools fetch ez-tools` works again: the pins of EvtxECmd and LECmd match their current downloads.

### Changed
- Pins: hayabusa 4.5.2. Its license is now RPL-1.5 (AGPL-3.0 up to 4.5.1): check it before you fetch it.

## [0.4.0] - 2026-12-17

### Added
- The onboard tool playbook starts with a tool sweep: every forensic program is reported as found, found in a usual
  install folder Mordecai does not look in (wired in with the analyst's approval), or missing with how to get it.

### Removed
- The local Zeek tool (`local_zeek`) and Zeek in the local tools list: Zeek's logs come from Security Onion.

## [0.3.0] - 2026-12-16

### Added
- Dashboard: messages sent while Mordecai works are queued and sent when the run ends, instead of stopping it.
- Dashboard: plans and reports have a plain **Open** button; the system asks which app to open the file with.
- Connectors page: a **Local tools** section (each forensic program on this host, what it is for, installed or how to
  get it) and a table of the rules and data sets the tools read.
- Dashboard: the running build (release tag and commit) in the status bar and on the Settings page.
- capa: its library signatures are a rule set (`capa-sigs`), fetched once at install and carried in air-gap bundles.
- Sigma: agents search the community rules on this host and use one by its id; every fitting result is back-tested,
  and a zero names the query's fields that have no data. The core+ package (medium rules too); chainsaw honors
  `min_level`.
- Living-off-the-land: LOLBAS, GTFOBins and LOOBins kept on this host with a lookup tool; LOTL hunting skills
  and rules in the agent prompts, the planner and two playbooks.
- Agents: lessons the team kept relearning are now in their prompts.
- Volatility: names the missing Windows symbol tables, and keeps hand-added ones.

### Fixed
- capa never ran: the pip package ships no library signatures and capa refused to start without them.
- FLOSS never ran: its `--only` option swallowed the sample path.
- Sigma back-test: names the endpoint index when the Security Onion default finds nothing.
- MemProcFS was missing from `mordecai local-tools status`.

### Changed
- Pins: hayabusa 4.5.1, chainsaw 2.18.1.

## [0.2.1] - 2026-12-04

### Added
- Tests on GitHub for every pull request, Dependabot, a weekly check of the local tool pins, rule-set age in
  `rules status` and `doctor`, and tagged releases.

## [0.2.0] - 2026-12-04

First tagged release.
