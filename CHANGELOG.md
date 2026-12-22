# Changelog

What changed in each release of Mordecai. Every pull request adds its change under **Unreleased**; a release renames
that section to its version and date (see *Making a release* in the README). The dashboard's status bar and Settings
page show the build that is running.

## [Unreleased]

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
