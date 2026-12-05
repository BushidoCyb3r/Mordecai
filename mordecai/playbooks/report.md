# Playbook: write a report from this case's data
Objective: a report built from this case's data only (case record, conversations, tool results, case files), in
the format of the analyst's own reports. Nothing is made up: every fact is cited and checked, and anything missing
is asked, never guessed.

0. **What exists first:** `case_summary` and `subagent_list`. If the record is empty, or parts of the work did not
   run, say so in one line (what ran, what did not) and offer two ways on: run the missing work first, or report
   what exists with the open parts marked "not completed". Never present unfinished work as complete.
   **Then ask the analyst once, briefly,** before assigning anyone (defaults they can accept by replying "default"):
   1. Report type (e.g. incident report, status update, hunt or emulation results, executive summary). Default: incident report.
   2. Audience and distribution.
   3. The period it covers, and anything it must include. Default: the whole case.
   Then stop and wait. Record each answer with `case_analyst_statement`, quoting the analyst's own words exactly.
1. **Task the reporter** with the answers, verbatim, and their statement ids (STA-...).
2. **When the reporter returns `needs_input`** (questions, conflicting sources, or a report template waiting for
   approval in Skills): ask the analyst exactly those questions. Record each answer with `case_analyst_statement`,
   then follow up with the same reporter (`subagent_message`) giving the statement ids. Never answer for the analyst
   and never fill a gap yourself.
3. **Present the draft:** the file and version, its questions and gaps, and the verifier's warnings. The analyst
   reviews it and may edit the file directly.
4. **Final:** only when the analyst says it is final, task the same reporter to finalize it (`report_finalize`;
   the analyst approves). If the analyst edited the draft, the reporter reads their changes and proposes what it
   learned as skill updates (how it writes and what it asks, never facts).
