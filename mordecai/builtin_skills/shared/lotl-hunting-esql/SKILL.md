---
name: lotl-hunting-esql
description: Tested ES|QL for living-off-the-land (LOTL) hunts on Elastic Defend data (logs-endpoint.events.*) - coverage per host and day, LOLBin parent -> child stacks, renamed or moved system tools, rare command shapes, encoded PowerShell, discovery bursts, servers starting shells, download-and-run and reverse shells, fileless memfd, LOLBins on the network - and the ES|QL traps. Use with lotl-hunting (LOLBins, LOLBAS, GTFOBins, LOOBins).
expert: shared
source: Mordecai built-in
---

# LOTL queries for Elastic Defend (ES|QL)

Method, verdicts and benign clearing: `lotl-hunting`. Literal ISO timestamps only.
P = `FROM logs-endpoint.events.process-* | WHERE @timestamp >= "<start>" AND @timestamp < "<end>" AND event.action
IN ("start", "exec")`. A new program is `start` on Windows and `exec` on Linux and macOS; `fork` is not one.
L = the tools for the hypothesis, e.g. "certutil.exe", "bitsadmin.exe", "mshta.exe", "rundll32.exe",
"regsvr32.exe", "msiexec.exe", "wmic.exe", "cscript.exe", "wscript.exe", "powershell.exe", "cmd.exe", "msbuild.exe",
"installutil.exe", "cmstp.exe", "schtasks.exe", "sc.exe", "reg.exe", "netsh.exe", "ntdsutil.exe", "vssadmin.exe",
"wevtutil.exe", "curl.exe", "certreq.exe".

0. Coverage, one row per host: P `| EVAL d = DATE_TRUNC(1 day, @timestamp) | STATS n = COUNT(*), cmd =
   COUNT(process.command_line), parent = COUNT(process.parent.name), orig = COUNT(process.pe.original_file_name),
   days = COUNT_DISTINCT(d), t0 = MIN(@timestamp), t1 = MAX(@timestamp) BY host.os.type, host.name`. Fewer days than
   the window, or cmd well below n: count that host per day (BY d) to find the gap. orig exists on Windows only.
1. Parent -> child: P `| EVAL n = TO_LOWER(process.name), o = TO_LOWER(process.pe.original_file_name), p =
   TO_LOWER(process.parent.name) | WHERE n IN (L) OR o IN (L) | STATS c = COUNT(*), hosts =
   COUNT_DISTINCT(host.name), t0 = MIN(@timestamp) BY n, p | SORT c ASC | LIMIT 200`
2. Renamed or moved: P `| EVAL n = TO_LOWER(process.name), o = TO_LOWER(process.pe.original_file_name), x =
   TO_LOWER(process.executable) | WHERE (o IN (L) AND n != o) OR (n IN (L) AND NOT (x LIKE "c:?windows?system32?*"
   OR x LIKE "c:?windows?syswow64?*" OR x LIKE "c:?windows?microsoft.net?*")) | STATS c = COUNT(*) BY n, o, x`
3. Rare command shapes: P `| EVAL n = TO_LOWER(process.name) | WHERE n IN (L) | EVAL shape =
   LEFT(REPLACE(TO_LOWER(process.command_line), "[0-9]+", "#"), 160) | STATS c = COUNT(*), hosts =
   COUNT_DISTINCT(host.name) BY n, shape | WHERE hosts <= 2 | SORT c ASC | LIMIT 50`
4. Encoded or obfuscated: P `| EVAL n = TO_LOWER(process.name), cl = TO_LOWER(process.command_line) | WHERE n IN
   ("cmd.exe", "powershell.exe", "pwsh.exe") AND (cl LIKE "*^*" OR cl LIKE "* -e *" OR cl LIKE "* -en*" OR cl LIKE
   "* -ec *" OR cl LIKE "*frombase64string*" OR cl LIKE "*downloadstring*" OR LENGTH(cl) > 1000) | STATS c =
   COUNT(*) BY host.name, n`
5. Discovery bursts: P `| EVAL n = TO_LOWER(process.name) | WHERE n IN ("whoami.exe", "net.exe", "net1.exe",
   "nltest.exe", "ipconfig.exe", "systeminfo.exe", "tasklist.exe", "quser.exe", "netstat.exe", "whoami", "id",
   "uname", "hostname", "ifconfig", "netstat", "ss", "getent", "sw_vers", "system_profiler", "dscl") | EVAL b =
   DATE_TRUNC(10 minutes, @timestamp) | STATS tools = COUNT_DISTINCT(n), c = COUNT(*) BY host.name, user.name, b |
   WHERE tools >= 4 | SORT tools DESC | LIMIT 50`
6. Servers starting shells: P `| EVAL n = TO_LOWER(process.name), p = TO_LOWER(process.parent.name) | WHERE p IN
   ("w3wp.exe", "sqlservr.exe", "httpd", "apache2", "nginx", "java", "node", "postgres") AND n IN ("cmd.exe",
   "powershell.exe", "sh", "bash", "dash", "python3", "perl", "curl", "wget", "nc", "whoami", "id") | STATS c =
   COUNT(*) BY host.name, p, n`. Versioned names such as php-fpm8.2 need LIKE "php-fpm*".
7. Download-and-run, reverse shells: P `| EVAL cl = TO_LOWER(process.command_line) | WHERE cl LIKE "*/dev/tcp/*" OR
   cl LIKE "*curl*|*sh*" OR cl LIKE "*wget*|*sh*" OR cl LIKE "*base64 -d*|*sh*" OR cl LIKE "*nc -e*" OR cl LIKE
   "*mkfifo*" OR cl LIKE "*pty.spawn*" | STATS c = COUNT(*) BY host.name, user.name, process.name`
8. Fileless (Linux): event.action == "memfd_create" in place of start/exec, then STATS c = COUNT(*) BY process.name.
   Browsers, systemd and desktop tools do it; a shell or interpreter should not.
9. On the network: `FROM logs-endpoint.events.network-* | WHERE @timestamp >= "<start>" AND @timestamp < "<end>" AND
   event.action IN ("connection_attempted", "lookup_requested") | EVAL n = TO_LOWER(process.name) | WHERE n IN (L) |
   STATS c = COUNT(*), names = COUNT_DISTINCT(dns.question.name), dsts = COUNT_DISTINCT(destination.ip) BY
   host.name, n | SORT c DESC`. certutil, mshta, regsvr32, rundll32 or msbuild reaching the internet is a strong
   lead. cscript to localhost:47001 or 5985 is the winrm command.
Drill down on one host, one tool and a short window: KEEP @timestamp, user.name, process.pid, process.parent.name,
process.command_line (network: dns.question.name, destination.ip, destination.port).

## Traps
- TO_LOWER() on names and command lines (there is no LOWER()): LIKE is case-sensitive.
- In LIKE a backslash escapes: match Windows path separators with `?`, as in query 2. pwsh.exe lives in Program Files.
- LIMIT and the tool's row cap (200 by default: "returned" equal to the cap means rows were cut) truncate silently,
  and VALUES() of command lines floods the output. Aggregate first, read the tail ascending, and say how many rows
  you read.
- Sysmon 1 and Security 4688 in ECS use the same process.* names in their own indices: filter on event.code and
  confirm the fields with field_values first.
- Zero rows: run the same query for a tool you know ran (cmd.exe, bash) as a positive control.

(Report whether this skill worked: skill_feedback or skills_used.)
