# ProxiFyre configuration reference

ProxiFyre reads `app-config.json` from the directory containing the resolved `ProxiFyre.exe`. The GUI is the recommended editor: it validates the complete model, preserves unknown JSON properties, writes atomically, and keeps the previous file as `app-config.json.bak`.

Configuration changes do not alter a running service. Use **Apply & Restart** in the GUI, or restart `ProxiFyreService` after editing the file manually.

## Optional unelevated console mode

The normal GUI and Windows service workflows remain elevated. A portable manager can instead start the engine in an explicitly limited, interactive console mode:

```console
ProxiFyre.exe --allow-not-admin
```

`--allow-not-admin` is an exact, case-sensitive opt-in and is accepted only for a normal interactive run. It cannot be combined with Topshelf's `install`, `uninstall`, `start`, or `stop` lifecycle commands or its `command` service-control verb, and it has no effect on service execution. Windows Packet Filter must already be installed and accessible; if the engine cannot open the driver, startup fails instead of silently running without redirection. The engine writes a prominent warning to the console and log whenever the limited mode is active.

Process ownership lookup is best effort for a standard user. ProxiFyre can route applications it resolves normally, but Windows may deny access to protected, elevated, system, or other-user processes. Traffic with an unresolved owner remains direct, including when the configuration contains the `"appNames": [""]` catch-all. This fail-direct behavior prevents an unresolved privileged process from being mistaken for an ordinary catch-all match, but it also means the mode is **not** a strict current-user isolation or leak-prevention boundary. Use the elevated service when complete machine-wide attribution and enforcement are required.

## Complete example

```json
{
  "logLevel": "Info",
  "bypassLan": true,
  "proxies": [
    {
      "id": "office",
      "appNames": ["chrome", "firefox"],
      "socks5ProxyEndpoint": "proxy.example.com:1080",
      "username": "example-user",
      "password": "example-password",
      "socks5Transport": "TCP",
      "supportedProtocols": ["TCP", "UDP"],
      "supportedAddressFamilies": ["IPv4", "IPv6"]
    },
    {
      "appNames": [""],
      "socks5ProxyEndpoint": "tls-proxy.example.com:443",
      "socks5Transport": "TLS",
      "tlsServerName": "tls-proxy.example.com",
      "tlsPinnedSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "tlsAllowInvalidCertificate": false,
      "supportedProtocols": ["TCP"],
      "supportedAddressFamilies": ["IPv4"]
    }
  ],
  "excludes": [
    "vpn-client.exe",
    "C:\\Program Files\\Local App\\NotProxied.exe"
  ],
  "dns": {
    "mode": "Proxy",
    "proxyId": "office",
    "serverOverride": "1.1.1.1"
  }
}
```

## Top-level properties

| Property | Description |
| --- | --- |
| `logLevel` | `Error`, `Warning`, `Info`, `Debug`, or `All`. Missing or unsupported values fall back to `Info`. |
| `bypassLan` | When `true`, supported local IPv4 ranges remain direct. Default: `false`. |
| `proxies` | One or more ordered routing rules. The first matching rule wins. |
| `excludes` | Process names or paths that always bypass proxy routing. |
| `dns` | Optional global DNS routing. Omitted means `Direct`. See [DNS routing](#dns-routing). |

## Routing rule properties

| Property | Description |
| --- | --- |
| `id` | Optional stable identifier used to reference this rule's proxy, for example from `dns.proxyId`. 1–64 letters, digits, `-`, `_`, or `.`; unique, case-insensitive. Unlike the rule position it survives reordering. An empty or whitespace id means no id. An invalid or duplicate id is an error only when `dns.proxyId` in `Proxy` mode refers to it; otherwise it is reported as a warning, has no effect, and is removed when the GUI saves the configuration. Two exceptions: every rule with an id that `dns.proxyId` names keeps it, and of rules sharing any other valid id, the first keeps it. |
| `enabled` | When `false`, the engine skips the rule at startup and leaves it in the file so it can be turned back on later. Omitted, `null`, or `true` means the rule is active. The strings `"true"` and `"false"` are also accepted and saved as booleans; any other value, such as a number or `"yes"`, or two keys that differ only in case (`enabled` and `Enabled`), is ignored with an `ENABLED_FLAG_IGNORED` warning, so the rule stays enabled as it was before this property existed; the GUI drops the ignored value when it saves. Existing configurations without this property are unchanged. When upgrading to 2.8.0, a `false` value that an earlier version ignored takes effect; if that rule is the DNS proxy in `Proxy` mode, the service does not start until the rule is enabled. ProxiFyre 2.7.0 and earlier do not recognize `enabled` and run every rule, including disabled ones; before going back to such a version, delete the disabled rules or at least move a disabled catch-all rule last, because it would otherwise shadow every later rule. |
| `appNames` | Application names, path substrings, or path patterns such as `C:\Games\**` matched by this rule. An explicit empty string is the catch-all. See [Application matching and rule order](#application-matching-and-rule-order). |
| `includeChildren` | When `true`, processes started by an application this rule matches, and their descendants up to 256 process levels, use this rule's proxy too, even when their executables are elsewhere. This holds unless a rule matches the process directly, an exclusion matches it or a process between it and the application, or a nearer ancestor is routed by another `includeChildren` rule (the nearest such ancestor decides). Omitted, `null`, or `false` means only the matched applications themselves. Accepted values and ignored values follow `enabled`; an ignored value leaves the option off with an `INCLUDE_CHILDREN_IGNORED` warning. Available since 2.10.0. See [Child processes](#child-processes). |
| `socks5ProxyEndpoint` | SOCKS5 hostname or IPv4 address plus port, for example `proxy.example.com:1080`. |
| `username`, `password` | Optional SOCKS5 authentication. Configure both or neither. |
| `socks5Transport` | `TCP` for normal SOCKS5 or `TLS` for SOCKS5-over-TLS. Default: `TCP`. |
| `tlsServerName` | TLS SNI and certificate-validation name. Defaults to the endpoint hostname. |
| `tlsPinnedSha256` | Optional SHA-256 fingerprint of the expected leaf certificate. |
| `tlsAllowInvalidCertificate` | Disables normal certificate validation. Default: `false`; avoid this without a pin. |
| `supportedProtocols` | `TCP`, `UDP`, or both. Omitted means both. |
| `supportedAddressFamilies` | `IPv4`, `IPv6`, or both. Omitted means both. |

## Application matching and rule order

Routing rules are evaluated from top to bottom. The first matching rule wins.

- A value containing neither `/` nor `\` matches the whole executable name, case-insensitively. `firefox` and `firefox.exe` match `firefox.exe`; `firefox` does not match `NewFirefox.exe`.
- A value containing `/` or `\` but no `*` or `?` is matched as a substring of the process's full path. This is useful for applications installed beneath a variable package directory.
- A value containing `/` or `\` and at least one `*` or `?` is a path pattern. It must match the process's whole executable path, case-insensitively, including non-ASCII letters such as Cyrillic (see [Path patterns](#path-patterns)). `C:\Games\**` matches every program in `C:\Games` and its subfolders, and the GUI's **Add folder...** button adds exactly that form.
- `/` and `\` are equivalent in every entry, including exclusions: `C:/Tools/` is the same as `C:\Tools\`. The entry is kept in the file as typed.
- An explicit empty string (`""`) matches every application not already matched or excluded. Put this catch-all rule last: without [child-process](#child-processes) tracking it shadows every later rule, and with tracking it acts after inheritance wherever it stands.
- Null and whitespace-only entries are ignored; spaces are not a catch-all.

The validator warns about duplicate, overlapping, or shadowed matches without changing rule order. Overlap and shadowing between rules, and catch-all ordering, consider only enabled rules, so you can keep an unused alternative rule disabled beside an active one for the same application. The GUI still warns, on the rule's row and in the rule editor, when a disabled catch-all rule is not last, because it would shadow every later rule if enabled again or run by ProxiFyre 2.7.0 or earlier. Duplicate matches within a single rule are reported whether or not that rule is enabled.

At least one proxy rule is required; every rule may be disabled, in which case the service starts but proxies no applications and validation reports a warning. The exception is DNS `Proxy` mode: the rule selected by `dns.proxyId` must stay enabled, otherwise validation reports the `DNS_PROXY_DISABLED` error, along with any other problem with that rule's DNS settings, and the service does not start (see [Proxy mode](#proxy-mode)). Disabled rules are still validated (a broken endpoint remains an error) so they can be re-enabled safely. A rule with no meaningful `appNames` entry is retained for compatibility but never matches a process, and validation reports a warning.

### Path patterns

| Pattern element | Meaning |
| --- | --- |
| `?` | Exactly one UTF-16 code unit other than `\`. A character outside the Basic Multilingual Plane is two code units and is therefore written `??`. |
| `*` | Zero or more characters within one folder or file name. `C:\Games\*.exe` matches `C:\Games\a.exe` but not `C:\Games\Sub\a.exe`. |
| `**` as a whole segment | Zero or more whole folders. `C:\Games\**` matches everything beneath `C:\Games`; `C:\Games\**\game.exe` matches `game.exe` directly in `C:\Games` or in any subfolder. At the end of a pattern it stands for at least one name, so `C:\Games\**` does not match a file whose path is `C:\Games` itself. Inside a longer segment, such as `a**b`, it behaves like `*`. |

Examples (as typed in the GUI; in the JSON file every `\` is written as `\\`, for example `"C:\\Games\\**"`):

| Entry | Matches |
| --- | --- |
| `C:\Games\**` | Every program in `C:\Games` and all of its subfolders. |
| `C:\Users\*\AppData\Local\Discord\app-*\Discord.exe` | Discord for any user and any versioned `app-` folder. |
| `**\chrome.exe` | `chrome.exe` in any folder on any drive. |
| `\\fileserver\tools\**` | Programs started from that network share. |

Notes:

- A pattern must start with a drive (`C:\`, or a segment such as `?:` or `*:` that matches one), a UNC share (`\\server\...`, or `\\**\...` / `\**\...` for any share), or `**`. A pattern that does not start that way, or that is written with a `\\?\` or `\\.\` prefix, never matches a full path; the validator reports `APP_PATTERN_NOT_ANCHORED` or `EXCLUSION_PATTERN_NOT_ANCHORED`. The engine still evaluates the entry; it simply does not match.
- The validator also warns about a pattern that can never match because it contains an empty folder name (`C:\\Games\**`, a doubled separator, or a trailing `\`) (`*_PATTERN_EMPTY_SEGMENT`), leading or trailing whitespace (`*_PATTERN_SURROUNDING_WHITESPACE`), or a `.` or `..` folder (`*_PATTERN_DOT_SEGMENT`), since Windows reports executable paths without them. Entries that cannot match are ignored when reporting overlap or shadowing. A plain path or an `excludes` name is a substring, so its spaces are matched as written and are not reported. An `appNames` file name with trailing whitespace, such as `"chrome "`, gets `APP_NAME_TRAILING_WHITESPACE`: Windows file names cannot end with a space, so it matches only a file such as `chrome .exe`.
- A pattern must match the whole file name, extension included. Unlike the name entry `chrome`, the pattern `**\chrome` matches only a file named exactly `chrome`, not `chrome.exe`. A pattern whose file name has no wildcard and no `.` is reported (`APP_PATTERN_NO_EXTENSION` or `EXCLUSION_PATTERN_NO_EXTENSION`), with the `.exe` form as the suggested fix.
- Letters are compared one UTF-16 code unit at a time after invariant uppercasing, as .NET `ToUpperInvariant` does: `игры` matches `ИГРЫ`, but `ß` is not expanded to `SS`, so `C:\Strasse\**` does not match `C:\Straße\x.exe`.
- A pattern reaching every folder on every drive, such as `**\*`, `?:\**`, or `**\*.exe`, or every folder on one drive, such as `C:\**` or the plain path `C:\`, is reported as shadowing a later file-name entry such as `chrome`, as is one whose file name names that application (`C:\Games\chrome*.exe`). A pattern limited to some folders, such as `C:\Games\*.exe`, is not, because the overlap depends on where the application is installed. A pattern limited only by a file name, such as `**\chrome.exe`, is compared with folder entries the same way as a name entry, so `**\chrome.exe` and `C:\Games\**` are not reported as overlapping. A plain path whose last component is a file-name stem, such as `C:\Apps\chrome`, is reported against `**\chrome*.exe` and `**\chrome.exe`, because both can match `C:\Apps\chrome.exe`. The warning assumes the application runs from a drive letter: `?:\**` does not match programs started from a network share.
- A plain path entry that starts with whitespace before its drive or share, such as `" C:\Tools\"`, never matches; the validator reports `*_PATH_LEADING_WHITESPACE`.
- A `/` entry that now matches every program, or every program on a drive, where earlier versions matched nothing with it, is reported as `APP_MATCH_SLASH_NORMALIZED_BROAD` or `EXCLUSION_SLASH_NORMALIZED_BROAD` instead of the usual `*_SLASH_NORMALIZED` warning. Examples are `/`, `:/`, and `C:/`, which become substrings found in every path (or every path on `C:`), and patterns whose file name matches nearly every program, such as `**/*`, `**/*.exe`, `**/*.ex?`, `?:/**`, and `C:/**`.
- A pattern written with `\` that matches every program, or every program on one drive, such as `**\*`, `**\*.exe`, `?:\**`, or `C:\**`, is reported too. A pattern that skips only programs directly in a drive root, such as `?:\*\**` or `C:\*\**`, counts as well. As an exclusion it is a warning (`EXCLUSION_PATTERN_BROAD`), because it keeps all of those programs out of the proxy; in `appNames` it is an information message (`APP_PATTERN_BROAD`). Plain substrings such as `C:\` and `\` matched the same way in earlier versions and are not reported.
- Wildcards in a name-form entry, such as `chrome*` without any `\`, are not supported and never match. The validator reports `APP_NAME_WILDCARD_UNSUPPORTED` or `EXCLUSION_NAME_WILDCARD_UNSUPPORTED`; write `**\chrome*.exe` instead.
- Environment variables such as `%LOCALAPPDATA%` are not expanded.
- The path being matched is the Win32 path of the executable. For a path pattern, a `\\?\` or NT `\??\` prefix is ignored, and a `\\?\UNC\server\share` or `\??\UNC\server\share` path is matched as `\\server\share`. The `?` of either prefix in an entry is not a wildcard, and a pattern written with one never matches. Substring entries are not prefix-stripped: `\\server\share\` does not match a process whose path is reported as `\\?\UNC\server\share\...`.
- Whether a program started from a mapped network drive is reported with the drive letter or with a UNC path has not been verified on Windows. If a drive-letter pattern does not match such a program, add the UNC form as well.
- Network activity attributed to a Windows service hosted in `svchost.exe` may carry only the service name, not a path; such an owner never matches a path pattern.
- The validator reports a pattern that overlaps an earlier or later rule the same way as other overlapping entries. The overlap check is conservative: it may warn about two entries that could match the same program even when none currently does.

Behavior changes in 2.9.0:

- `/` in a path entry is now treated as `\`. Previously an entry such as `C:/Tools/` never matched, because Windows paths use `\`; it now matches programs under `C:\Tools`, and an exclusion written that way now takes effect. The validator reports this as a warning (`APP_MATCH_SLASH_NORMALIZED` or `EXCLUSION_SLASH_NORMALIZED`), and the service logs it at startup. Validation warnings are written before the configured log level is applied, so they appear even when `logLevel` is Error. The entry is kept in the file as typed.
- Names, path substrings, and exclusions of every kind are now compared with invariant Unicode uppercase, not only path patterns. In 2.8.0 the engine used the C runtime `towupper` without calling `setlocale`. In that setup non-ASCII letters such as Cyrillic or `ä` were, as far as we can tell, compared case-sensitively; that earlier behavior has not been verified on Windows. An existing entry such as `игра` or `Ärger` can now match a process whose name or path differs only in case.
- Path entries containing `*` or `?` are now patterns. Previously they were substrings, which almost never occur in a path, so such entries almost never matched. The `?` of a leading `\\?\` prefix does not count: an entry such as `\\?\UNC\server\share\` is still a substring and matches as before. Only the whole prefix counts, though. An entry with only part of one, such as `?\UNC\` or `\\?` with no trailing `\`, used to be a substring that could match a process started through a long path. It is now a pattern that never matches, and the validator's `*_PATTERN_NOT_ANCHORED` warning explains how to write it with the whole `\\?\` prefix.
- ProxiFyre 2.8.0 and earlier treat patterns as never matching and do not match entries written with `/`. Before going back to such a version, replace patterns with plain path substrings, for example `C:\Games\` instead of `C:\Games\**`, and `/` with `\`.

## Child processes

Some applications do their network work in helper processes they start themselves, for example a command-line tool that runs `node.exe`, `git.exe`, or a shell from its own folder or from the system. Set `"includeChildren": true` on the application's rule (in the GUI, **Also route child processes started by these applications**) to route those helpers through the same proxy:

```json
{
  "appNames": ["codex"],
  "includeChildren": true,
  "socks5ProxyEndpoint": "127.0.0.1:1080"
}
```

How a connection's process is matched (since 2.10.0):

1. [Exclusions](#exclusions) are checked first, against the process itself. An excluded process is never proxied, whatever its parents are.
2. Rules that match the process itself are tried in order, exactly as without this option: the first rule with a matching entry other than the catch-all routes it (the catch-all acts last, in step 4). A child that a rule matches this way uses that rule, not its parent's.
3. Otherwise the process's ancestors are visited, nearest first (parent, then grandparent, and so on). For each ancestor:
   1. If the ancestor matches an [exclusion](#exclusions), the walk stops there: an excluded ancestor **breaks the chain**. Neither that ancestor nor anything further up is inherited from.
   2. Otherwise the rule that routes the ancestor is found as in step 2: the first rule, in order, with a matching entry other than the catch-all. If that rule has `includeChildren`, it decides for the process. If it has not, the ancestor passes nothing on and the walk continues with the next ancestor, as for an ancestor that no rule matches. A later rule with `includeChildren` that also matches the ancestor does not take its children: that rule is shadowed for the ancestor, so put the rule with `includeChildren` first.
4. If no ancestor decided, including after a broken chain, the catch-all rule (`""`), if any, applies. Without a catch-all the process is not proxied (it connects directly).

An exclusion therefore does two things: the excluded process itself is never proxied, and it cuts off everything that was started through it from the applications above it. Breaking the chain only removes inheritance. The process itself is not excluded, so it is treated like any other process that no rule matches: the catch-all takes it, and without a catch-all it goes direct.

Example. `codex` has `includeChildren`, and `powershell` is excluded:

```json
{
  "excludes": ["powershell"],
  "proxies": [
    { "appNames": ["codex"], "includeChildren": true, "socks5ProxyEndpoint": "127.0.0.1:1080" },
    { "appNames": [""], "socks5ProxyEndpoint": "127.0.0.1:1081" }
  ]
}
```

| Process (started by) | Result |
| --- | --- |
| `codex.exe` | proxy 1080 (direct match) |
| `git.exe` ← `codex.exe` | proxy 1080 (inherited from `codex.exe`) |
| `git.exe` ← `cmd.exe` ← `codex.exe` | proxy 1080 (`cmd.exe` is not excluded) |
| `powershell.exe` ← `codex.exe` | direct: excluded itself, step 1 |
| `git.exe` ← `powershell.exe` ← `codex.exe` | proxy 1081, the catch-all: the chain breaks at `powershell.exe`, so `codex.exe` is not consulted. Without the catch-all rule it would connect directly. |
| `node.exe` ← `cmd.exe` ← `powershell.exe` ← `codex.exe` | proxy 1081, for the same reason; the broken chain applies at any level of the chain, up to 256 levels |

Exclusion entries are matched against an ancestor exactly as against the process itself (a file name is a substring match on the file name, a path entry is a substring of the full path, a path pattern must match the whole path). So `"excludes": ["cmd"]` stops the chain at every `cmd.exe`, and also at any other program whose name contains `cmd`. An ancestor whose full path cannot be determined (for example a process that has already exited and whose image path was not available) can be excluded by a file-name entry only. The validator warns about exclusions that match a shell or terminal host (`cmd`, `powershell`, `pwsh`, `wt`, `windowsterminal`, `openconsole`, `bash`, `wsl`; `INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN`), because excluding one cuts off every helper started through it. Path exclusions are checked against the usual locations of those programs, so a folder such as `C:\Windows\System32\` or `C:\Program Files\PowerShell\`, or a pattern such as `C:\Windows\**`, is warned about too; a shell installed elsewhere is not recognized by its path. System processes such as `svchost` or `lsass` are not on that list: an application never starts them. Neither is `conhost.exe`, which runs beside a shell and the programs it starts, not between an application and them. The validator also warns when an exclusion matches a named entry of an enabled `includeChildren` rule (`INCLUDE_CHILDREN_APP_EXCLUDED`): that application is then never proxied and passes nothing on, so the rule's option has no effect for it. Exclusion names are substrings (`code` excludes `codex.exe`), and only an exclusion that matches wherever the program is installed is reported: a name, `**\codex.exe` or `\codex.exe` against `codex`, or `C:\Tools\` against `C:\Tools\codex.exe`, but not `C:\Tools\` against `codex`. To keep a single program direct, exclude it: nothing else changes if it starts no helpers, and the helpers it starts lose inheritance from the applications above it. A program that should use a different proxy than its parent can instead get a rule of its own: a direct match is decided before the ancestors are visited, so exclusions of its ancestors do not affect it.

Inheritance follows the actual process tree, not executable names: a `node.exe` started by the matched application is proxied, while another `node.exe` started from Explorer is not. While ProxiFyre keeps running, a process stays a descendant after its parent exits, for as long as it runs, and so do the processes it starts: a launcher or updater that starts a tool and exits immediately does not cut the tool off, however long the tool runs. An exited process is forgotten about 10 minutes after its last running descendant exits, or earlier when the service stops.

**A service restart loses inheritance through processes that had already exited.** When the service starts (or is restarted, for example with **Apply & Restart** in the GUI), it learns the process tree only from the processes that are running at that moment and from the processes that start later. Processes that exited earlier are not known, so a running descendant whose chain leads through one of them no longer inherits: `node.exe` (running) ← `cmd.exe` (exited) ← `codex.exe` (exited) loses codex's proxy for its new connections, and goes to the catch-all or connects directly. To restore it, restart the application itself (here, the `node` server, started again from codex), or make sure every process between the application and the descendant is still running when the service starts. Connections that were already open keep the decision made for them. Only processes started as children are covered. Windows services, scheduled tasks, COM or WMI servers, and processes started through a broker such as `explorer.exe` or `RuntimeBroker.exe` are not children of the application in the Windows process tree, even when the application asked for them.

The option has no cost and changes nothing unless at least one enabled rule sets it and lists at least one application (not only the catch-all). Then the service follows process starts with an Event Tracing for Windows (ETW) session named `ProxiFyreProcessTree`, which is stopped when the service stops or restarts. The session requires the elevated service on Windows 8.1 or later. If it cannot be started (for example on Windows 7, in the unelevated console mode, or when the system has no free trace sessions), the service still starts: a warning names the cause, and an error says that `includeChildren` is off for that run. Child processes are then not included, the catch-all keeps its position in the rule order, and every other rule keeps working. There is no fallback that follows processes another way. Only one ProxiFyre service or console instance on a system follows process starts; a second one logs a warning and runs without child processes instead of taking over the first one's session. If Windows reports lost events, a child may be missed and go to the catch-all or directly; the log reports how many, and the service compares its view with the running processes every few minutes to repair what was lost. The process list is limited to 65,536 entries; if it fills up (which takes tens of thousands of running processes), the log says so with a warning. The walk up the parent chain follows at most 256 process levels; a descendant further away from the matched application than that does not inherit and goes to the catch-all or connects directly.

Notes:

- **The catch-all always acts last** while process tracking runs, that is, when at least one enabled rule has `includeChildren` and lists at least one application (not only the catch-all), and the trace session started: inheritance is tried before it, even if the catch-all rule is not the last rule in the file. Without such a rule, or when tracking could not start, the catch-all keeps its position in the rule order, as before 2.10.0, so a catch-all that is not last shadows every later rule. Put the catch-all last anyway (`CATCH_ALL_NOT_LAST`).
- Only the rule that routes a process passes its children on: the first rule, in order, with an entry that matches the process. If an earlier rule matches the same application, a later rule with `includeChildren` for it is shadowed and does not route its children either. If the earlier rule has no `includeChildren`, they go on to the next ancestor, or to the catch-all; if it has, they inherit through the earlier rule, with its proxy instead of the later rule's. Put the rule with `includeChildren` first.
- An earlier folder, path or pattern entry can shadow a later `includeChildren` rule in the same way, depending on where the application is installed. For example, rule 1 `C:\Tools\**` (what the **Add folder...** button produces) and rule 2 `codex` with `includeChildren`: if codex is in `C:\Tools`, rule 1 routes it and codex's children do not inherit from rule 2. When the validator can tell that the two entries overlap, it reports `APP_MATCH_SHADOWED`. When it cannot, because that depends on the install location, it reports `INCLUDE_CHILDREN_MAY_BE_SHADOWED` for an enabled later rule with `includeChildren`. This also applies when the later entry is a pattern that only names a file, such as `**\codex.exe`, or a path that is not tied to a drive or share, such as `\Codex\codex.exe`; both are compared by their file name, a name entry without an extension also matching `name.exe`. A later entry written as a full path on a drive or share (`C:\Tools\codex.exe`) is compared with the earlier entry by `APP_MATCH_SHADOWED` only. The check is a best-effort estimate: it cannot know where the application is installed. Put `includeChildren` rules before folder rules. If the earlier folder rule itself has `includeChildren`, the children still inherit, but through that rule's proxy; the warning then says so, and suggests moving the later rule before it only if the children should use the later rule's proxy.
- `includeChildren` on a rule that only contains the catch-all has no effect (`INCLUDE_CHILDREN_NO_EFFECT`), and neither does it on a disabled rule, which the validator reports as a warning (`INCLUDE_CHILDREN_RULE_DISABLED`).
- Setting it on a shell or a system process, such as `explorer`, `cmd`, `powershell`, `pwsh`, `WindowsTerminal`, or `svchost`, routes most programs the user runs. The same goes for a folder or pattern that covers them, such as `C:\Windows\System32\`, `C:\Windows\*.exe`, or `C:\**`. The validator warns (`INCLUDE_CHILDREN_BROAD_ROOT`) for both; match the application instead.
- Each connection is decided when its first packet is seen, and keeps that decision until it closes, whatever later happens to the process tree. ProxiFyre carries the decision over its periodic refreshes of the connection table, matching a TCP connection by its addresses and ports, or a UDP endpoint by its local address and port, together with the owning process ID and the creation time Windows records for the connection or endpoint. The decision is made again only when the rules or exclusions are changed while ProxiFyre runs (`includeChildren` flags can only be set before it starts), or in one narrow race: a packet that is being routed at the very instant of a table refresh stores its decision on the entry the refresh replaced, so the next packet decides again. That second answer differs from the first only when the process is less than 5 seconds old and ProxiFyre learned of one of its parents in between, when ProxiFyre could not open the process at the first packet but can later, or when more than 65,536 processes are being tracked at once.
- A new connection of a process takes the process's ancestry as ProxiFyre knows it. For a process older than 5 seconds the ancestry is fixed for as long as the process runs. A process whose parent had already exited before ProxiFyre learned of the parent's start (a launcher that starts a tool and exits within a fraction of a second) can miss inheritance for the connections it makes in its first seconds; The same applies when Windows reports a parent's exit before its start (the order of these reports is not guaranteed). ProxiFyre looks again for its new connections during the first 5 seconds of the process's life.
- A short-lived helper that connects and exits before its first packet is routed is still attributed to its parent: while no process holds its ID, a process that exited within the last minute is taken as the owner of its connection. If Windows cannot confirm which process holds an ID after ProxiFyre missed an exit (anything except a protected process that cannot be opened), the connection is not attributed to the old process and is routed as an unknown process (catch-all, if any). A process created after the connection or endpoint itself (Windows records when each was created) is not taken as its owner either: its ID was reused after the real owner exited, so the process that held the ID at that moment is used, or, if ProxiFyre did not know it, the connection is routed as an unknown process.
- A parent is checked against Windows when ProxiFyre has not seen it exit: if another process held its ID by the time the child started (the parent's exit was still being reported, or the report was lost), that process is taken as the parent instead. A parent whose exit was lost and whose ID has since been freed again cannot be checked and is still trusted.
- Parents, children and connections are compared by the system clock. If the clock is set back (for example when a virtual machine resumes, or after a large time correction), a child can look older than its parent, or a connection older than its process. Such processes can lose inheritance until they exit. This is a known limitation; a tolerance would weaken the protection against reused process IDs.
- If the trace session stops unexpectedly (for example, another tool stops it), the log says so with a warning. Decisions already made stay, and processes already known keep inheriting, but processes started after that are not included until the service restarts.
- An ancestor started from a mapped network drive is compared by its UNC path (`\\server\share\...`), not by the drive letter: Windows reports such a process start with the network redirector's path, and drive letters belong to a user's logon session, which the service does not see. Use the UNC form or the file name in the entries that should match such an ancestor (see also the mapped-drive note under [path patterns](#path-patterns) for the process itself).
- `includeChildren` is available since ProxiFyre 2.10.0. ProxiFyre 2.9.0 and earlier ignore it and keep it in the file; with them, child processes are routed by their own names as before, and exclusions do not affect any inheritance.

## Exclusions

Exclusions take priority over all routing rules, including the catch-all. With [child processes](#child-processes) (`includeChildren`, since 2.10.0), an excluded process also stops the inheritance of every process started through it. They deliberately use permissive substring matching: a name is compared with the process filename and a path-form entry with the full path. For example, `chrome` also excludes `chrome_proxy.exe`. A path-form exclusion containing `*` or `?` is a [path pattern](#path-patterns) instead and must match the whole executable path; `C:\Games\**` excludes everything beneath `C:\Games`.

When ProxiFyre is used alongside another VPN or tunnel, exclude that product's carrier process if necessary. Otherwise a catch-all rule can capture the outer tunnel traffic and make the proxy connection recursively depend on itself.

## Protocols and address families

`supportedProtocols` accepts `TCP`, `UDP`, or both. Omission means both for backward compatibility. An explicit empty list also retains the legacy both-protocol behavior, but the GUI requires newly edited rules to select at least one protocol.

`supportedAddressFamilies` accepts `IPv4`, `IPv6`, or both. Omission means both; an explicit empty list or an unknown value is invalid.

If a matched rule does not support the destination address family, ProxiFyre blocks that traffic instead of allowing it to pass directly or sending it to an incompatible SOCKS path. Selecting only `IPv4`, for example, prevents an IPv6 leak while allowing applications such as browsers to fall back to IPv4.

IPv6 destination routing also requires:

- working IPv6 connectivity on the client, because ProxiFyre redirects packets the application emits rather than creating IPv6 reachability;
- a SOCKS5 server that accepts IPv6 target addresses (`ATYP=4`); and
- an upstream proxy reachable through IPv4. The endpoint itself must be an IPv4 literal or a hostname with an A record; IPv6-literal and AAAA-only upstreams are not supported.

Fragmented IPv6 datagrams are passed through directly to avoid rewriting an incomplete packet. Applications that emit oversized fragmented UDP datagrams can therefore bypass the proxy; TCP and path-MTU-aware UDP such as normal QUIC traffic are unaffected. There are two exceptions, both for first fragments, which are the only fragments that carry ports: a first fragment addressed to port 53 is dropped in DNS `Proxy` mode (see [Proxy mode](#proxy-mode)), and a first fragment sent by one of ProxiFyre's local proxy listeners is dropped in every mode (see [Local listener replies and TCP close handling](#local-listener-replies-and-tcp-close-handling)).

Behavior changes in 2.9.1:

- When the TCP control connection of a UDP association sends FIN (or data) after `UDP ASSOCIATE` and the `TCP` transport is used, the association is no longer retired at the next maintenance scan, as 2.4.0 through 2.9.0 did. The FIN is remembered, and the association is retired only when no datagram has been received from the SOCKS5 relay for 5 seconds after the FIN, or after the last datagram the relay delivered later. Only datagrams received from the relay count: datagrams the application sends do not extend the grace. A relay that keeps answering therefore keeps its association, even when a keepalive probe later finds the connection reset, but a flow the relay does not answer (one-way traffic such as RTP or syslog) or answers less often than every 5 seconds is re-associated repeatedly after a FIN. For a per-port UDP association the cycle is about 6 to 7 seconds plus the new SOCKS5 handshake: the maintenance scan runs about once a second, and the scan that decides to retire the association only closes its sockets and marks it for removal, while the next scan, about 1 second later, erases it; datagrams that arrive in between go to the closed socket and are dropped, so each cycle loses about 1 second of traffic. A reset before any FIN still retires the association at once, and so does a connection timeout error reported by TCP keepalive (a connection that disappeared silently), which is treated like a reset; a FIN and a reset arriving within one maintenance scan are seen as a reset only. This applies to the per-port UDP associations; the DNS proxy's shared UDP association follows the same rule, see [Shared UDP association](#shared-udp-association). ProxiFyre now also enables TCP keepalive on the control connection of the per-port UDP associations (first probe after 60 seconds idle), so a connection that disappeared silently ends with a timeout error, which is treated like a reset. The `TLS` transport still treats any data, EOF, or socket error on the control connection as the end of the session.

## LAN bypass

Set `bypassLan` to `true` to keep these local IPv4 destinations direct while matched internet traffic uses the proxy:

- `10.0.0.0/8`
- `172.16.0.0/12`
- `192.168.0.0/16`
- `169.254.0.0/16` (link-local/APIPA)
- `224.0.0.0/4` (multicast)

Changing this setting requires a service restart.

In DNS `Proxy` mode, DNS takes precedence over LAN bypass: a query addressed to a LAN resolver such as `192.168.1.1:53` is still sent through the DNS proxy, while all other LAN traffic stays direct. See [DNS routing](#dns-routing).

## Local listener replies and TCP close handling

ProxiFyre redirects a matched connection to a local listener and translates the listener's replies back before the application sees them. Three rules apply to every proxied connection, not only to DNS:

- **A reply that cannot be translated back is dropped.** A reply from a local listener is addressed to the original server only because redirection swapped the addresses, so it must never reach the network. It is dropped when its TCP connection or UDP endpoint is no longer tracked, when it is the first fragment of a fragmented reply, or when its SOCKS5 relay header is malformed or of the other address family. Earlier releases passed such packets toward the original server. The first such drop after the service starts is logged once as a warning, and a count is logged at `Info` level at most every five seconds while drops continue. Later fragments of a fragmented reply carry no ports, cannot be attributed to a listener, and are still passed.
- **A TCP connection is tracked through its whole close.** The FIN/ACK exchange is translated in both directions instead of reaching the real server. A reset (RST) ends the connection immediately; segments the local proxy had already sent when the reset arrived are dropped without the warning and are counted at `Debug` level only.
- **ICMP errors about proxied UDP replies are dropped.** A UDP reply reaches the application as if it came from the remote endpoint, although it came from the proxy. If the application has already closed its socket when the reply arrives, Windows answers with an ICMP "port unreachable" error (ICMPv6 "destination unreachable" for IPv6) addressed to that remote endpoint. The error is sent from the computer's own address, outside the proxy, and quotes the reply, so it would reveal the computer's address and the reply's contents to the remote endpoint. ProxiFyre drops an outbound ICMP or ICMPv6 error when the UDP datagram it quotes was addressed to a local port whose UDP traffic ProxiFyre redirected to a proxy within the last 15 minutes. This applies in either DNS mode, to every rule that proxies `UDP`. It also covers a datagram that port received directly from the network: the sender already knows the computer's address, and only its error report is lost. Other ICMP traffic, such as `ping`, neighbor discovery and errors about unproxied traffic, is passed. The first such drop after the service starts is logged at `Info`, naming the local port, and later ones are counted at `Debug`. Proxied TCP is not affected: Windows answers a TCP segment for a closed connection with a reset, which is translated like any other segment (see above).

When a rule proxies `UDP` for an address family, or in DNS `Proxy` mode, outbound ICMP of that family (ICMPv6 for IPv6) is filtered by ProxiFyre rather than passed by the driver. The filter is placed ahead of the LAN bypass filters. ICMP that is not dropped is passed unchanged. If the filter cannot be installed, the service does not start; a proxy added while the service runs is then rejected instead.

A proxied TCP connection that stays idle for more than 5 minutes loses its redirect entry; see [Limitations](#limitations).

## DNS routing

The optional `dns` object controls conventional DNS: UDP and TCP traffic to destination port 53, for IPv4 and IPv6. It is a global policy that applies to every process, independently of `appNames` rules and `excludes`. Windows normally resolves names in the DNS Client service (`Dnscache`, hosted by `svchost.exe`) rather than in the requesting application, so a per-application DNS rule could not be attributed reliably; ProxiFyre therefore does not try to.

| Property | Description |
| --- | --- |
| `mode` | `Direct` (default when `dns` or `mode` is omitted) or `Proxy`, case-insensitive. |
| `proxyId` | Required in `Proxy` mode: the `id` of the proxy rule whose SOCKS5 proxy carries DNS. That rule must support both `TCP` and `UDP` (omitting `supportedProtocols` means both). |
| `serverOverride` | Optional, `Proxy` mode only: an IPv4 or IPv6 literal with an optional port that the SOCKS5 proxy queries instead of the server Windows addressed, for example `1.1.1.1`, `1.1.1.1:53`, `2606:4700:4700::1111`, or `[2606:4700:4700::1111]:53`. Host names are rejected so the override never needs DNS itself. |

Configurations written before DNS routing existed load and save unchanged. The exceptions are configurations that already contained a rule property named `id` or a top-level property named `dns`. Earlier releases preserved and ignored both; they are now interpreted:

- A rule `id` that is invalid or duplicated, including one written as a JSON object or array, is only a warning unless DNS `Proxy` mode refers to it, so such a configuration still starts; the GUI removes it on the next save unless `dns.proxyId` names it. An empty `id` means no id. A number or `true`/`false` is read as text the way .NET formats it, for example `1.0` as `1` and `true` as `True`.
- A `dns` value must be an object (or `null`, which means `Direct`), and its `mode`, `proxyId`, and `serverOverride` must not be objects or arrays. Anything else, such as `"dns": "8.8.8.8"`, is a configuration error that names the property, and the service does not start until it is removed or replaced with a DNS policy object.
- A rule with two `id` keys that differ only in case (`id` and `ID`), or two top-level `dns` keys, is a configuration error that names them, because reading one would discard the other.
- A `dns` object is validated like a new one: a `mode` other than `Direct` or `Proxy` (`DNS_MODE_UNKNOWN`), or `Proxy` mode whose `proxyId` is missing or names no rule (`DNS_PROXY_ID_MISSING`, `DNS_PROXY_NOT_FOUND`), also stops the service.

### Direct mode

UDP and TCP DNS to port 53 bypass every SOCKS5 proxy for both address families, whatever process sends it. This is the behavior of configurations without a `dns` section.

> **Behavior change on upgrade:** earlier releases bypassed only UDP port 53. TCP port 53 was routed like any other TCP traffic of the owning process, so a catch-all or application rule could send it through a proxy. In `Direct` mode, which also applies to existing configurations without a `dns` section, TCP/53 is now always direct as well, so DNS uses one consistent path whether or not an answer was truncated. Rules that previously carried TCP port 53 through a proxy no longer do so; use `Proxy` mode to route DNS through a proxy.

### Proxy mode

All captured UDP and TCP DNS is sent through the selected proxy. The selected rule must be enabled; a disabled DNS proxy is a configuration error and the service will not start. Queries from the Windows DNS Client service and from applications with their own resolvers are treated the same.

- **UDP** goes through one SOCKS5 control connection and one `UDP ASSOCIATE` per address family, shared by every query (see [Shared UDP association](#shared-udp-association)).
- **TCP** goes through a SOCKS5 `CONNECT` per connection, the same path as application TCP traffic.

ProxiFyre never falls back to sending DNS directly. The DNS policy itself drops a query when:

- the selected proxy could not be created at startup, or the configuration is rejected by the engine;
- the proxy does not accept the destination's address family (for example IPv6 DNS with an IPv4-only rule);
- a `serverOverride` is configured and the query is addressed to a server of the other address family (an IPv4 override blocks queries to IPv6 servers and vice versa);
- the packet cannot be redirected, such as a TCP connection to port 53 that was opened before ProxiFyre started, or a datagram too large to carry the SOCKS5 UDP header;
- a UDP datagram is too short to carry a DNS header (12 bytes): the shared association tells answers apart by DNS message ID, so it cannot be relayed;
- the datagram is fragmented. Only the first fragment carries the UDP or TCP header, so only a first fragment (IPv4 or IPv6) addressed to port 53 can be recognized as DNS; it is dropped, which also prevents the datagram from being reassembled at the server. Later fragments carry no ports, cannot be classified, and are passed unchanged, so other fragmented traffic is not affected. In `Direct` mode fragmented DNS is passed like any other DNS; or
- it is addressed to a configured SOCKS5 server and its sending process cannot be determined (see [Recursion and ProxiFyre's own traffic](#recursion-and-proxifyres-own-traffic)).

For these drops the engine logs one warning per cause, address family, and transport, followed by a count of dropped packets at most every five seconds.

A query can also fail after it has been redirected to the DNS proxy's local listener: the SOCKS5 connection, authentication, TLS handshake, or `UDP ASSOCIATE` fails, or the proxy disconnects. The query is then not sent directly either. For TCP these failures are reported by the local proxy server in the same way as for application traffic; for UDP, see [Shared UDP association](#shared-udp-association).

Whether name resolution still succeeds after a drop depends on Windows: it retries, and may try its other configured DNS servers, but ProxiFyre does not control that.

Windows retries a failed query and, for UDP answers marked truncated, retries over TCP; both go through the same proxy. ProxiFyre does not inspect payloads to decide what is DNS: only destination port 53 is classified.

An answer can arrive after the application has closed its socket, for example the answer to a query Windows had already retransmitted. Windows then reports the datagram with an ICMP "port unreachable" error addressed to the DNS server the application queried, and that error quotes the answer. Because the answer came from the DNS proxy and not from that server, ProxiFyre drops outbound ICMP and ICMPv6 errors that quote a packet sent from port 53 in `Proxy` mode, so the answer does not leave the computer in clear. Other ICMP traffic, such as `ping`, is passed. The first such drop after the service starts is logged at `Info` and later ones are counted at `Debug`. The same protection applies to application UDP that a rule proxies, in either mode; see [Local listener replies and TCP close handling](#local-listener-replies-and-tcp-close-handling).

If the selected proxy cannot be created when the service starts (for example its host name does not resolve or its listeners cannot be opened), the service still starts but **all DNS is blocked until the service is restarted** after the cause is fixed. The engine log says so explicitly. An unknown `mode` value stops the service from starting instead of being treated as `Direct`.

The selection is made by `proxyId`, never by position, so reordering rules does not change the DNS proxy. If the referenced rule is removed or renamed, validation fails with `DNS_PROXY_NOT_FOUND`; ProxiFyre never silently switches to another proxy. The GUI assigns an id such as `proxy-1` to a rule when it is selected as the DNS proxy and the rule has no id, an invalid id, or an id another rule also uses, and it clears the id on a duplicated copy.

### Shared UDP association

UDP DNS of each address family goes through a single SOCKS5 control connection and `UDP ASSOCIATE`, however many processes and source ports send queries. Only queries that arrive while the association is being opened (when the first query arrives, or after it was closed) wait for the SOCKS5 handshake (and, with `TLS` transport, the TLS handshake); after that, queries are sent at once.

- **Matching answers to queries.** While a query is in flight, its DNS message ID is replaced by a unique, randomly chosen ID. The answer carrying that ID is returned to the socket that asked, with the socket's own message ID, but only if it also carries the query's question (name, ignoring case, type and class). A question-less error response from the server is accepted too. A retransmission from the same socket reuses the ID. Up to 4,096 queries can be in flight; a query without an answer is forgotten after 10 seconds. An answer that matches no query in flight, or whose question differs, is dropped. A query whose question section cannot be parsed is dropped.
- **Source of the answer.** The answer is presented as coming from the server Windows queried, whatever source address (IPv4 or IPv6) the SOCKS5 relay reports, because a resolver discards an answer from an address it did not query. RFC 1928 relays report the server that answered (the `serverOverride` server when one is set); some report their own address. This applies with or without a `serverOverride`.
- **Large answers.** An answer that does not fit in one unfragmented 1,280-byte packet is returned truncated, as a DNS server would: the TC bit is set and only the header and question are kept. Windows then repeats the query over TCP through the same proxy. Without this, the reply from ProxiFyre's local listener would be fragmented and could not be delivered.
- **Opening and reopening.** The association is opened when the first query arrives; up to 64 queries wait for it, each for at most 3 seconds (Windows retransmits a query after about a second). It is closed, and reopened on the next query (possibly after a delay, see below), when its control connection closes (with the `TLS` transport, a close or any data on it; with `TCP`, a reset before any FIN, or a FIN after which no datagram has been received from the relay for 5 seconds; a connection that silently disappeared is detected by TCP keepalive, and its timeout error retires the association as a reset does), its relay socket fails, or it looks silently dead: at least three queries sent after the last datagram from the relay went unanswered, and it has been open for at least 30 seconds. Queries to a resolver that never answers therefore do not close an association that keeps delivering other answers. Queries in flight when the association closes are lost, and Windows retries them.
- **When it cannot be opened.** Queries are dropped, never sent directly. The next attempt waits 1 second, doubling after each failure up to 30 seconds; queries arriving meanwhile are dropped. An association that closes less than 30 seconds after opening, or that is closed because queries stopped being answered, also delays the next attempt, except that there is no delay when the association received a non-empty datagram from the relay and was retired because its post-FIN grace ran out (see the 2.9.1 note below). If that association worked (it received a non-empty datagram from the relay and lived at least 5 seconds), the delay restarts at 1 second, so a relay whose UDP path dies on idle, or a server that ends associations early, is retried quickly each time. One that received nothing, or died within seconds, makes the delay grow, so a server that accepts `UDP ASSOCIATE` and then fails is not reconnected in a tight loop and a relay that never answers is retried less and less often. The delay also resets once an association has proved itself: a non-empty datagram arrived from the relay after it had been open for 30 seconds, or it closed at that age for any reason other than unanswered queries. Queries waiting when a failure starts a backoff are dropped.
- **Logging.** Per address family, the first failure to open an association since an association last received something (or since the service started) is logged as a warning and later failures at `Debug`. Every successful open and every close is logged at `Info` with its reason and, when the next attempt is delayed, the delay. When an association closes after queries were sent through it and nothing ever came back, a warning says so. If 10 seconds or more passed since its first query (or it was closed because queries stopped being answered), the warning says that either the SOCKS5 server's UDP relay does not work or the DNS servers Windows queries cannot be reached from the proxy (a local resolver without a `serverOverride`, for example); if the association ended sooner (its control connection closed or its relay socket failed), it says that instead, with the reason; if the relay socket failed before any query could be sent, it says that. Each of these three warnings is given once until an answer arrives, so one does not hide another. Counts of dropped queries and answers are logged at `Info` at most every 30 seconds, and once more when the service stops. At `Debug`, two more cumulative counters are logged, at most every 30 seconds when they changed, when the DNS relay's association closes, and once more when the service stops: `DNS routing: UDP DNS queries redirected to the DNS relay listener so far` (outbound UDP DNS queries the router rewrote for the relay's local listener) and `DNS relay: stage counters` (datagrams received on the listener, queries sent to the SOCKS5 relay and relay send failures with the last WSA error, datagrams received from the relay, answers delivered to clients, and queries dropped by reason). Comparing them in order shows at which stage a query or answer went missing.

The local listener accepts a datagram only from a source port from which ProxiFyre redirected a UDP DNS query in the last 30 seconds, never from a loopback address, and only if it names port 53 of the address it came from (the server the client queried) or, with a `serverOverride`, the override. So a local process cannot use it to reach other destinations through the proxy. The listener is bound to all local addresses, like the proxy's other local listeners, so another host that guesses an authorized port could still make the proxy send a DNS query to port 53 of whatever source address its datagram claims, or to the override. It never receives the answer, which is delivered to the local client port. When the service stops, the DNS relays stop while packet filtering is still active and stay known to the filter until it has stopped, so answers they send while stopping never leave the computer; new UDP DNS is dropped meanwhile, without a warning.

Behavior changes in 2.9.1 (DNS proxy's shared UDP association):

- The rule for a FIN on the TCP control connection described under [Protocols and address families](#protocols-and-address-families) applies here too. The DNS proxy's shared association is removed in the same maintenance pass, so, unlike a per-port association, it has no extra delay of about 1 second before it is erased. Since 2.9.1, reopening it does not wait for the DNS retry backoff when the association received a non-empty datagram from the relay and was retired because its post-FIN grace ran out; if it delivered nothing, the usual backoff applies. Since 2.9.1 an empty (zero-length) datagram from the relay is not a sign of life for the DNS proxy's shared association: it cannot carry a SOCKS5 UDP header. The same holds for the post-FIN grace of the per-port UDP associations, but there an empty datagram still refreshes the 5-minute idle timer, which counts packets in either direction. Any non-empty datagram from the relay counts as a sign of life and refreshes the post-FIN grace, including malformed or unmatched ones. A relay that keeps sending only such junk at least every 5 seconds after a FIN therefore keeps the association open, while DNS answers fail, until the junk stops. A relay that does this is unlikely in practice. TCP keepalive, which detects a control connection that disappeared silently, already existed for the DNS relay, but a `WSAETIMEDOUT` from it was ignored there; since 2.9.1 it is a hard error like a reset.

### Server override

Without `serverOverride`, each query keeps its original destination: the SOCKS5 server is asked to reach the DNS server Windows queried. That fails when Windows uses a local resolver, such as a home router at `192.168.1.1`, which the remote SOCKS5 server cannot reach. Set `serverOverride` to a resolver that is reachable from the SOCKS5 server, such as `1.1.1.1`.

With an override, only the SOCKS5 destination changes: the `UDP ASSOCIATE` datagram header or the `CONNECT` target names the override, while the packets the application sees keep the original server address. A UDP answer comes back from the override server and is presented as coming from the server the resolver queried (see [Shared UDP association](#shared-udp-association)). Checksums are recalculated on every rewritten packet.

### Examples

Direct (default; equivalent to omitting `dns`):

```json
"dns": { "mode": "Direct" }
```

Proxy through the rule with `"id": "office"`, keeping the original DNS servers:

```json
"dns": { "mode": "Proxy", "proxyId": "office" }
```

Proxy with an IPv4 override for a configuration that uses a router-provided resolver:

```json
"dns": { "mode": "Proxy", "proxyId": "office", "serverOverride": "1.1.1.1" }
```

### Recursion and ProxiFyre's own traffic

SOCKS5 endpoint host names are resolved once while the configuration is loaded, before packet filtering starts, so that lookup is never captured. ProxiFyre's own traffic to a configured SOCKS5 server is never redirected into the DNS proxy, even if it is addressed to port 53, while queries from any other process to a host that is both a SOCKS5 server and a resolver follow the DNS policy like any other query, including `serverOverride`:

- **TCP:** ProxiFyre connects to a SOCKS5 server only on its configured port. A TCP packet to port 53 of a SOCKS5 server is therefore a candidate for ProxiFyre's own traffic only when that server is configured on port 53, and it is exempt only when its sending process is ProxiFyre itself.
- **UDP:** the only ProxiFyre UDP traffic to a SOCKS5 server's address that can reach this check goes to the UDP relay endpoints the server returns for `UDP ASSOCIATE`, both for application UDP and for the DNS proxy's shared association. (Replies from ProxiFyre's local UDP listeners can also be addressed to a SOCKS5 server's host, but they are handled as listener replies before any DNS decision and are never passed.) Unless a server has returned a relay on port 53, no UDP packet to port 53 of a SOCKS5 server can be ProxiFyre's own, so all of them follow the DNS policy with no sender check. Once a relay on port 53 has been seen (logged once at Info), such a packet is exempt only when its sending process is ProxiFyre itself.

When a sender check is needed and the sender cannot be determined, even after the connection table is refreshed, the packet is dropped rather than passed or redirected. Senders that typically cannot be determined include traffic that Windows forwards on behalf of virtual machines or containers (for example through Hyper-V, WSL, or Internet Connection Sharing), which has no owning local process, and sockets owned by the kernel or by drivers rather than by a user-mode process.

The sender is taken from ProxiFyre's cached copy of the Windows connection tables, which is refreshed whenever a packet has to wait for its owner to be resolved, not on a timer. When a sender check is needed, this leaves a narrow residual race: if ProxiFyre closes one of its own sockets and another process reuses the same local port before the cache is next refreshed, that process's query can be treated as ProxiFyre's own and sent directly to the SOCKS5 server's address. The reverse, ProxiFyre's own packet attributed to a stale foreign owner, would send it into the DNS proxy, where it fails rather than leaving the machine directly. The race therefore applies only when a SOCKS5 server is configured on TCP port 53 or returns a UDP relay on port 53, and DNS is addressed to that server's own IP address. To avoid it, do not run a SOCKS5 server or its UDP relay on port 53 while using that server's address as a resolver in `Proxy` mode.

### Limitations

- Only conventional DNS on port 53 is affected. DNS over HTTPS, DNS over TLS, DNS over QUIC, mDNS (5353), and LLMNR (5355) are outside the scope of this feature; applications that resolve names internally over encrypted transports (for example browsers with secure DNS enabled) are routed according to their ordinary application rules.
- ProxiFyre does not change Windows DNS adapter settings, does not disable or reconfigure the DNS Client service, and does not run its own resolver or cache. Answers already cached by Windows before the service started or before `Proxy` mode was enabled are still served from that cache; run `ipconfig /flushdns` after switching modes for an immediate effect.
- Only traffic visible to the Windows Packet Filter layer is captured. Loopback and local resolvers (for example a resolver on `127.0.0.1` or `::1`, or a resolver inside a local VM or container reached through a virtual adapter that is not filtered) are not routed, and their own upstream queries are subject to the same policy only if they leave through a filtered adapter.
- All UDP DNS of one address family leaves the SOCKS5 server's relay from the same source port, so the per-query source port randomization Windows applies does not extend beyond the proxy. Between the SOCKS5 server and the DNS server, forged answers are guarded against by the random 16-bit message ID ProxiFyre assigns (and by the relay, if it accepts answers only from the servers it was asked to reach).
- Queries in flight when the shared UDP association is reopened are lost; Windows retries them.
- When the service is stopped, packet filtering stops and all traffic, including DNS, is direct.
- UDP sent to a broadcast or multicast link-layer address is passed before the DNS policy is applied, as it is for application traffic, so a port-53 datagram addressed to a broadcast or multicast address is not proxied. Conventional DNS is unicast.
- An IPv6 packet whose extension-header chain ProxiFyre cannot walk to a UDP or TCP header (for example one protected by AH or ESP, or a truncated chain) is passed without being classified.
- A proxied TCP connection that stays idle for more than 5 minutes loses its redirect entry. This applies to every proxied TCP connection, not only DNS. If the local proxy then sends first on that connection, its segments are dropped rather than sent to the real server, so the connection stalls until the application or the proxy times it out instead of being reset. A segment the application sends on such a connection is no longer redirected either: for application traffic it goes to the real server as before, which normally resets the connection; for DNS in `Proxy` mode it is dropped.
- Changing DNS settings requires a service restart.

## Authentication

Omit `username` and `password` when the SOCKS5 server does not require authentication. When authentication is enabled, both properties are required and each value must encode to no more than 255 bytes for the native SOCKS5 protocol.

Credentials remain plaintext in `app-config.json` because the service must read them. The GUI masks passwords and redacts configured or detected secret forms from diagnostics and recent-log summaries.

## SOCKS5 over TLS

Set `socks5Transport` to `"TLS"` for a TLS-protected SOCKS5 connection. This protects TCP `CONNECT` traffic and the UDP `ASSOCIATE` control channel; SOCKS5 UDP relay datagrams do not travel inside that TLS stream.

For a publicly trusted certificate, normally set only `tlsServerName` or allow it to default to the endpoint hostname. Normal Windows certificate-chain and hostname validation remains active.

For a self-signed laboratory endpoint, prefer `tlsPinnedSha256`. The pin is the expected leaf certificate's 32-byte SHA-256 fingerprint written as 64 hexadecimal characters; whitespace, colons, and hyphens are ignored during normalization. Pinning authenticates that exact certificate without requiring a public chain.

`tlsAllowInvalidCertificate: true` disables normal certificate validation and produces a prominent warning. With no pin, it disables upstream identity verification completely. The native transport currently negotiates TLS 1.2.

[Alighieri](https://github.com/wiresock/alighieri) provides a compatible SOCKS5-over-TLS listener.

## Logging

| Level | Intended use |
| --- | --- |
| `Error` | Failures only. |
| `Warning` | Failures and potentially unsafe or degraded conditions. |
| `Info` | Service lifecycle and configuration summaries. |
| `Debug` | Adds per-connection routing, proxy negotiation, and relay details. |
| `All` | Maximum native and managed detail. |

Engine logs are written beneath the `logs` directory beside `ProxiFyre.exe`. Changing `logLevel` requires a service restart. The Logs-tab **View filter** is display-only: it filters lines already written and does not change engine verbosity or require a restart.

For log following, rotation, file access, and troubleshooting, see [gui.md](gui.md#logs-and-notification-area).
