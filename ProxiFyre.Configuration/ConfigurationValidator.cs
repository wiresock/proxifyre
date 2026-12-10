using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;

namespace ProxiFyre.Configuration
{
    /// <summary>
    /// Returns structured diagnostics without logging or changing the supplied model.
    /// </summary>
    public sealed class ConfigurationValidator
    {
        /// <summary>
        /// RFC 1929 stores each authentication field behind a single-byte length.
        /// The C++/CLI bridge marshals managed credentials through the Windows ANSI
        /// encoding before enforcing this limit.
        /// </summary>
        public const int Socks5CredentialMaximumEncodedBytes = 255;

        private const uint ThreadAnsiCodePage = 3;
        private const uint NoBestFitCharacters = 0x00000400;
        private static readonly string[] SupportedLogLevels = { "Error", "Warning", "Info", "Debug", "All" };

        public ValidationResult Validate(ProxiFyreConfiguration configuration)
        {
            var issues = new List<ValidationIssue>();
            if (configuration == null)
            {
                issues.Add(Error("CONFIGURATION_NULL", "The configuration contains no settings.", null));
                return new ValidationResult(issues);
            }

            ValidateLogLevel(configuration.LogLevel, issues);
            ValidateExclusions(configuration.Excludes, issues);

            if (configuration.Proxies == null)
            {
                issues.Add(Error("PROXIES_MISSING", "The required proxies property is missing.", "proxies"));
                return new ValidationResult(issues);
            }
            if (configuration.Proxies.Count == 0)
            {
                issues.Add(Error("PROXIES_EMPTY", "At least one proxy rule must be configured.", "proxies"));
                return new ValidationResult(issues);
            }

            for (var index = 0; index < configuration.Proxies.Count; index++)
            {
                var rule = configuration.Proxies[index];
                if (rule == null)
                {
                    issues.Add(Error(
                        "PROXY_NULL",
                        "The proxy list contains a null entry. Remove it or replace it with a valid rule.",
                        RulePath(index),
                        index));
                    continue;
                }

                ValidateSingleRule(rule, index, issues);
            }

            // A null entry is not an enabled rule either (PROXY_NULL reports it); a list of only
            // null entries gets no warning because it has no rule to enable.
            if (configuration.Proxies.Any(rule => rule != null) && !configuration.Proxies.Any(IsEnabled))
            {
                issues.Add(Warning(
                    "PROXIES_ALL_DISABLED",
                    "No proxy rule is enabled, so no application traffic is proxied. Enable at least one rule.",
                    "proxies"));
            }

            ValidateCatchAllOrdering(configuration.Proxies, issues);
            ValidateIncludeChildrenExclusions(configuration.Proxies, configuration.Excludes, issues);
            ValidateIncludeChildrenAppExcluded(configuration.Proxies, configuration.Excludes, issues);
            ValidateApplicationOverlap(configuration.Proxies, issues);
            ValidateIncludeChildrenMayBeShadowed(configuration.Proxies, issues);
            ValidateProxyIds(configuration.Proxies, configuration.Dns, issues);
            ValidateDns(configuration.Dns, configuration.Proxies, issues);
            return new ValidationResult(issues);
        }

        public ValidationResult ValidateRule(ProxyRule rule, int? proxyRuleIndex = null)
        {
            var issues = new List<ValidationIssue>();
            if (rule == null)
            {
                issues.Add(Error(
                    "PROXY_NULL",
                    "The proxy rule is null.",
                    proxyRuleIndex.HasValue ? RulePath(proxyRuleIndex.Value) : "proxy",
                    proxyRuleIndex));
            }
            else
            {
                ValidateSingleRule(rule, proxyRuleIndex, issues);
            }
            return new ValidationResult(issues);
        }

        private static void ValidateLogLevel(string value, ICollection<ValidationIssue> issues)
        {
            if (string.IsNullOrWhiteSpace(value))
                return; // The engine's established fallback is Info.

            if (!SupportedLogLevels.Any(level => string.Equals(level, value.Trim(), StringComparison.OrdinalIgnoreCase)))
            {
                issues.Add(Warning(
                    "LOG_LEVEL_UNKNOWN",
                    "The log level is not recognized and the engine will use Info. Supported values are Error, Warning, Info, Debug, and All.",
                    "logLevel"));
            }
        }

        private static void ValidateExclusions(IList<string> excludes, ICollection<ValidationIssue> issues)
        {
            if (excludes == null)
                return;

            for (var index = 0; index < excludes.Count; index++)
            {
                if (string.IsNullOrWhiteSpace(excludes[index]))
                {
                    issues.Add(Warning(
                        "EXCLUSION_BLANK",
                        "Null and whitespace-only exclusions are ignored.",
                        "excludes[" + index + "]"));
                    continue;
                }

                ValidateMatchPattern(excludes[index], "EXCLUSION", "excludes[" + index + "]", null, issues);
            }
        }

        private static void ValidateSingleRule(ProxyRule rule, int? index, ICollection<ValidationIssue> issues)
        {
            var prefix = index.HasValue ? RulePath(index.Value) : "proxy";

            if (rule.IgnoredEnabledFlag != null)
            {
                issues.Add(Warning(
                    "ENABLED_FLAG_IGNORED",
                    "The rule's enabled flag (" + Abbreviate(rule.IgnoredEnabledFlag, 64) + ") is not a single true or false value, so " +
                    "it is ignored and the rule stays enabled. Set \"enabled\" to true or false; saving from the GUI " +
                    "removes the ignored value.",
                    prefix + ".enabled",
                    index));
            }

            ProxyEndpoint endpoint;
            EndpointParseError endpointError;
            if (!EndpointParser.TryParse(rule.Socks5ProxyEndpoint, out endpoint, out endpointError))
            {
                var code = "ENDPOINT_INVALID";
                var message = "The SOCKS5 endpoint must contain a hostname or IPv4 address and a port from 1 to 65535.";
                if (endpointError == EndpointParseError.Missing)
                {
                    code = "ENDPOINT_MISSING";
                    message = "A non-empty SOCKS5 proxy endpoint is required.";
                }
                else if (endpointError == EndpointParseError.InvalidPort || endpointError == EndpointParseError.MissingPort)
                {
                    code = "ENDPOINT_PORT_INVALID";
                    message = "The SOCKS5 endpoint port must be an integer from 1 to 65535.";
                }
                else if (endpointError == EndpointParseError.Ipv6UpstreamNotSupported)
                {
                    code = "ENDPOINT_IPV6_UNSUPPORTED";
                    message = "The current engine cannot connect to an IPv6-literal SOCKS5 endpoint; use an IPv4 address or a hostname with an A record.";
                }

                issues.Add(Error(code, message, prefix + ".socks5ProxyEndpoint", index));
            }

            var hasUsername = !string.IsNullOrEmpty(rule.Username);
            var hasPassword = !string.IsNullOrEmpty(rule.Password);
            if (hasUsername && !hasPassword)
            {
                issues.Add(Error(
                    "AUTH_PASSWORD_MISSING",
                    "A password is required when a username is configured.",
                    prefix + ".password",
                    index));
            }
            else if (!hasUsername && hasPassword)
            {
                issues.Add(Error(
                    "AUTH_USERNAME_MISSING",
                    "A username is required when a password is configured.",
                    prefix + ".username",
                    index));
            }

            ValidateCredentialLength(
                rule.Username,
                "AUTH_USERNAME_TOO_LONG",
                "The username must encode to no more than 255 bytes for SOCKS5 authentication.",
                prefix + ".username",
                index,
                issues);
            ValidateCredentialLength(
                rule.Password,
                "AUTH_PASSWORD_TOO_LONG",
                "The password must encode to no more than 255 bytes for SOCKS5 authentication.",
                prefix + ".password",
                index,
                issues);

            ValidateApplications(rule.AppNames, prefix, index, issues);
            ValidateIncludeChildren(rule, prefix, index, issues);
            ValidateProtocols(rule.SupportedProtocols, prefix, index, issues);
            ValidateAddressFamilies(rule.SupportedAddressFamilies, prefix, index, issues);
            ValidateTransportAndTls(rule, prefix, index, issues);
        }

        private static void ValidateCredentialLength(
            string value,
            string code,
            string message,
            string path,
            int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            if (string.IsNullOrEmpty(value))
                return;

            // These arguments match msclr::interop::marshal_as<std::string>, so the
            // service validates the bytes its unmanaged SOCKS5 layer will receive.
            var encodedByteCount = WideCharToMultiByte(
                ThreadAnsiCodePage,
                NoBestFitCharacters,
                value,
                value.Length,
                IntPtr.Zero,
                0,
                IntPtr.Zero,
                IntPtr.Zero);
            if (encodedByteCount == 0 || encodedByteCount > Socks5CredentialMaximumEncodedBytes)
                issues.Add(Error(code, message, path, ruleIndex));
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern int WideCharToMultiByte(
            uint codePage,
            uint flags,
            string wideCharacters,
            int wideCharacterCount,
            IntPtr multiByteCharacters,
            int multiByteCharacterCapacity,
            IntPtr defaultCharacter,
            IntPtr usedDefaultCharacter);

        private static void ValidateApplications(
            IList<string> appNames,
            string prefix,
            int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            if (appNames == null || appNames.Count == 0)
            {
                issues.Add(Warning(
                    "APP_NAMES_EMPTY",
                    "This rule has no application matches and will not match any process.",
                    prefix + ".appNames",
                    ruleIndex));
                return;
            }

            var meaningfulCount = 0;
            var catchAllCount = 0;
            // Entries are compared as the engine stores them: '/' and '\' are the same separator.
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (var index = 0; index < appNames.Count; index++)
            {
                var appName = appNames[index];
                if (appName == string.Empty)
                {
                    meaningfulCount++;
                    catchAllCount++;
                    continue;
                }
                if (string.IsNullOrWhiteSpace(appName))
                {
                    issues.Add(Warning(
                        "APP_NAME_WHITESPACE",
                        "Null and whitespace-only application matches are ignored. An explicit empty string, not spaces, is the catch-all.",
                        prefix + ".appNames[" + index + "]",
                        ruleIndex));
                    continue;
                }

                meaningfulCount++;
                ValidateMatchPattern(appName, "APP", prefix + ".appNames[" + index + "]", ruleIndex, issues);
                if (!seen.Add(ApplicationMatchPattern.CanonicalizePattern(appName)))
                {
                    issues.Add(Warning(
                        "APP_MATCH_DUPLICATE",
                        "This application match is duplicated within the same rule.",
                        prefix + ".appNames[" + index + "]",
                        ruleIndex));
                }
            }

            if (meaningfulCount == 0)
            {
                issues.Add(Warning(
                    "APP_NAMES_EMPTY",
                    "After blank entries are removed, this rule has no application matches.",
                    prefix + ".appNames",
                    ruleIndex));
            }
            if (catchAllCount > 1)
            {
                issues.Add(Warning(
                    "CATCH_ALL_DUPLICATE_IN_RULE",
                    "This rule contains the catch-all more than once; only one explicit empty string is needed.",
                    prefix + ".appNames",
                    ruleIndex));
            }
        }

        /// <summary>
        /// Executables whose descendants are, in practice, the whole session or every command a
        /// user runs. includeChildren on one of them proxies far more than one application.
        /// Compared with the file name of an entry, without ".exe", case-insensitively.
        /// </summary>
        private static readonly HashSet<string> BroadIncludeChildrenRoots = new HashSet<string>(
            new[]
            {
                "explorer", "services", "svchost", "wininit", "winlogon", "userinit", "sihost", "smss", "csrss",
                "lsass", "runtimebroker", "taskhostw", "dllhost", "rundll32", "wmiprvse", "msiexec", "taskeng",
                "cmd", "powershell", "pwsh", "wt", "windowsterminal", "openconsole", "conhost", "bash", "wsl"
            },
            StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Shells and terminal hosts: the programs an includeChildren application starts its helpers
        /// through. Excluding one of these cuts those helpers off (INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN).
        /// conhost.exe is not here: it runs beside the shell and the programs the shell starts, not
        /// between the application and them, so excluding it breaks no chain. OpenConsole.exe is kept
        /// until a real Windows Terminal shows whether it can sit above the shell.
        /// System processes such as svchost or lsass are not here: a user's application never starts them,
        /// so excluding them cannot break a chain.
        /// </summary>
        private static readonly HashSet<string> ChainShellAndLauncherNames = new HashSet<string>(
            new[] { "cmd", "powershell", "pwsh", "wt", "windowsterminal", "openconsole", "bash", "wsl" },
            StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Where Windows and common installers put the shells and terminal hosts of
        /// ChainShellAndLauncherNames, for path-form exclusions (a folder, a full path, or a path
        /// pattern). The drive is replaced by the entry's own drive letter, if it names one.
        /// </summary>
        private static readonly string[] ChainShellAndLauncherPaths =
        {
            @"C:\Windows\System32\cmd.exe",
            @"C:\Windows\SysWOW64\cmd.exe",
            @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            @"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
            @"C:\Program Files\PowerShell\7\pwsh.exe",
            @"C:\Windows\System32\wsl.exe",
            @"C:\Windows\System32\bash.exe",
            @"C:\Program Files\Git\bin\bash.exe",
            @"C:\Program Files\Git\usr\bin\bash.exe",
            @"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0.0.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe",
            @"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0.0.0_x64__8wekyb3d8bbwe\OpenConsole.exe",
            @"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0.0.0_x64__8wekyb3d8bbwe\wt.exe"
        };

        /// <summary>
        /// Where Windows puts the other programs of BroadIncludeChildrenRoots (the desktop, the
        /// session and service hosts), in addition to ChainShellAndLauncherPaths, for path-form
        /// includeChildren entries (a folder, a full path, or a path pattern).
        /// </summary>
        private static readonly string[] BroadSystemRootPaths =
        {
            @"C:\Windows\explorer.exe",
            @"C:\Windows\System32\services.exe",
            @"C:\Windows\System32\svchost.exe",
            @"C:\Windows\System32\wininit.exe",
            @"C:\Windows\System32\winlogon.exe",
            @"C:\Windows\System32\userinit.exe",
            @"C:\Windows\System32\sihost.exe",
            @"C:\Windows\System32\taskhostw.exe",
            @"C:\Windows\System32\RuntimeBroker.exe",
            @"C:\Windows\System32\dllhost.exe",
            @"C:\Windows\System32\rundll32.exe",
            @"C:\Windows\System32\wbem\WmiPrvSE.exe",
            @"C:\Windows\System32\msiexec.exe"
        };

        /// <summary>
        /// The "includeChildren" flag: an ignored value, a flag without effect, and roots whose
        /// descendants are most of the session.
        /// </summary>
        private static void ValidateIncludeChildren(ProxyRule rule, string prefix, int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            if (rule.IgnoredIncludeChildrenFlag != null)
            {
                issues.Add(Warning(
                    "INCLUDE_CHILDREN_IGNORED",
                    "The rule's includeChildren flag (" + Abbreviate(rule.IgnoredIncludeChildrenFlag, 64) + ") is not a " +
                    "single true or false value, so it is ignored and child processes are not included. Set " +
                    "\"includeChildren\" to true or false; saving from the GUI removes the ignored value.",
                    prefix + ".includeChildren",
                    ruleIndex));
            }

            if (!rule.IncludeChildren)
                return;

            var path = prefix + ".includeChildren";
            if (!IsEnabled(rule))
            {
                issues.Add(Warning(
                    "INCLUDE_CHILDREN_RULE_DISABLED",
                    "includeChildren has no effect while the rule is disabled.",
                    path,
                    ruleIndex));
            }

            var entries = (rule.AppNames ?? new List<string>())
                .Where(entry => !string.IsNullOrWhiteSpace(entry))
                .ToList();
            if (entries.Count == 0)
            {
                var catchAll = rule.AppNames != null && rule.AppNames.Any(entry => entry == string.Empty);
                issues.Add(Info(
                    "INCLUDE_CHILDREN_NO_EFFECT",
                    catchAll
                        ? "includeChildren has no effect on a catch-all rule: the empty match is never inherited from, and it already reaches every process that no other rule matches."
                        : "includeChildren has no effect because the rule has no application matches.",
                    path,
                    ruleIndex));
                return;
            }

            foreach (var entry in entries)
            {
                var root = IncludeChildrenRootName(entry);
                var broad = root != null && BroadIncludeChildrenRoots.Contains(root) ? root : null;
                var covers = false;
                if (broad == null && ApplicationMatchPattern.IsPathForm(entry.Trim()))
                {
                    // A folder or a path pattern that reaches the known locations of those programs,
                    // matched as the engine matches an application entry (a path pattern against the
                    // whole path, any other path-form entry as a part of it).
                    broad = MatchedKnownLocation(entry.Trim(), ChainShellAndLauncherPaths.Concat(BroadSystemRootPaths));
                    covers = broad != null;
                }
                if (broad == null)
                    continue;
                issues.Add(Warning(
                    "INCLUDE_CHILDREN_BROAD_ROOT",
                    "includeChildren on '" + Abbreviate(entry, 64) + "' " +
                    (covers ? "also matches " + broad + ".exe, so it " : string.Empty) +
                    "routes everything started from it (for a shell or the Windows desktop, most programs the user " +
                    "runs) through this proxy. Match the application itself instead.",
                    path,
                    ruleIndex));
            }
        }

        /// <summary>
        /// Whether the engine applies child-process inheritance: an enabled rule has
        /// includeChildren and at least one non-blank appNames entry.
        /// </summary>
        public static bool UsesInheritance(IEnumerable<ProxyRule> rules)
        {
            return rules != null && rules.Any(RuleUsesInheritance);
        }

        /// <summary>
        /// Whether includeChildren does anything for this rule: it is set, the rule is enabled and
        /// it has at least one non-blank appNames entry (a catch-all-only rule has none that
        /// counts). The grid's "(+ child processes)" marker follows this, as does UsesInheritance().
        /// </summary>
        public static bool RuleUsesInheritance(ProxyRule rule)
        {
            return rule != null && rule.IncludeChildren && IsEnabled(rule) &&
                   (rule.AppNames ?? new List<string>()).Any(entry => !string.IsNullOrWhiteSpace(entry));
        }

        /// <summary>
        /// The CATCH_ALL_NOT_LAST message, shared with the rule editor so both say the same.
        /// While a rule uses includeChildren the engine applies the catch-all after every other
        /// rule; without child-process tracking (it needs administrator rights) the first match wins.
        /// </summary>
        public static string CatchAllNotLastMessage(bool inheritanceActive)
        {
            return inheritanceActive
                ? "This catch-all rule is not last. While a rule uses includeChildren it is applied after every " +
                  "other rule, but if child-process tracking is unavailable at runtime (it needs administrator " +
                  "rights) it shadows every rule after it because the first matching proxy wins. Move it last."
                : "This catch-all rule shadows every rule after it because the first matching proxy wins. Move it last.";
        }

        /// <summary>
        /// The message for named entries beside the catch-all in one rule, or null when they are
        /// not redundant. While inheritance is in use (this rule or another enabled rule has
        /// includeChildren) they still count: on this rule a named entry is an inheritance root
        /// (the catch-all entry never is), and on any rule a named entry is a direct match, which
        /// wins over an ancestor's includeChildren rule, while the catch-all acts after
        /// inheritance. Example: rule 1 "codex" with includeChildren, rule 2 ["", "node"]: the
        /// "node" entry sends codex's node child to rule 2.
        /// </summary>
        public static string NamedEntriesBesideCatchAllMessage(bool usesInheritance)
        {
            return usesInheritance
                ? null
                : "Named application entries in a catch-all rule are redundant because the empty match reaches every remaining application.";
        }

        /// <summary>
        /// An exclusion also ends child-process inheritance: the engine walks a process's ancestors
        /// from the nearest one, and an ancestor that matches an exclusion stops the walk, so
        /// nothing further up is inherited. Excluding a shell or launcher that includeChildren
        /// applications start their helpers through (cmd, powershell, ...) therefore cuts those
        /// helpers off from the application's proxy. File-name entries are checked against the
        /// names in ChainShellAndLauncherNames (shells and terminal hosts; system processes are not
        /// started by applications); path-form entries (a folder such as C:\Windows\System32\, a
        /// full path, or a path pattern) against the usual locations of those programs,
        /// ChainShellAndLauncherPaths, matched as the engine matches an exclusion.
        /// </summary>
        private static void ValidateIncludeChildrenExclusions(IList<ProxyRule> rules, IList<string> excludes,
            ICollection<ValidationIssue> issues)
        {
            if (excludes == null || !UsesInheritance(rules))
                return;

            for (var index = 0; index < excludes.Count; index++)
            {
                var entry = excludes[index];
                if (string.IsNullOrWhiteSpace(entry))
                    continue;
                entry = entry.Trim();
                string shell;
                if (ApplicationMatchPattern.IsPathForm(entry))
                {
                    shell = ShellPathMatchedByExclusion(entry);
                }
                else
                {
                    if (ApplicationMatchPattern.HasWildcard(entry))
                        continue; // a file name with a wildcard never matches
                    shell = ChainShellAndLauncherNames
                        .Where(root => (root + ".exe").IndexOf(entry, StringComparison.OrdinalIgnoreCase) >= 0)
                        .OrderBy(root => root, StringComparer.OrdinalIgnoreCase)
                        .FirstOrDefault();
                }
                if (shell == null)
                    continue;

                issues.Add(Warning(
                    "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN",
                    "The exclusion '" + Abbreviate(entry, 64) + "' matches " + shell + ".exe. A process that matches an exclusion " +
                    "also stops child-process inheritance: programs started through it do not inherit the proxy of an " +
                    "includeChildren application further up. Exclude the specific programs instead.",
                    "excludes[" + index + "]"));
            }
        }

        /// <summary>
        /// INCLUDE_CHILDREN_APP_EXCLUDED: an exclusion matches a named entry of an enabled
        /// includeChildren rule. Exclusions are checked first, against the process and every
        /// ancestor, so the application is never proxied and its child processes do not inherit
        /// from it either: the rule's includeChildren has no effect for that entry. The exclusion is
        /// matched as the engine matches it (match_exclusion_entry): a name is a substring of the
        /// file name ("code" excludes codex.exe), a path-form entry a substring of the path, a path
        /// pattern the whole path. An entry's file name is known but its folder is not, so only an
        /// exclusion that matches wherever the program is installed is reported.
        /// </summary>
        private static void ValidateIncludeChildrenAppExcluded(IList<ProxyRule> rules, IList<string> excludes,
            ICollection<ValidationIssue> issues)
        {
            if (excludes == null || rules == null)
                return;
            var exclusions = excludes
                .Select((entry, index) => new { Entry = entry?.Trim(), Index = index })
                .Where(item => !string.IsNullOrEmpty(item.Entry) && !ApplicationMatchPattern.IsNameWithWildcard(item.Entry))
                .ToList();
            if (exclusions.Count == 0)
                return;

            for (var ruleIndex = 0; ruleIndex < rules.Count; ruleIndex++)
            {
                var rule = rules[ruleIndex];
                if (rule == null || !RuleUsesInheritance(rule))
                    continue;
                for (var appIndex = 0; appIndex < rule.AppNames.Count; appIndex++)
                {
                    var value = rule.AppNames[appIndex];
                    if (string.IsNullOrWhiteSpace(value) || EntryCannotMatch(value))
                        continue;
                    var locations = RepresentativeProcesses(value.Trim());
                    if (locations.Count == 0)
                        continue;
                    var excluded = exclusions.FirstOrDefault(item =>
                        locations.All(process => ExclusionMatches(item.Entry, process.Name, process.Path)));
                    if (excluded == null)
                        continue;
                    issues.Add(Warning(
                        "INCLUDE_CHILDREN_APP_EXCLUDED",
                        "The exclusion '" + Abbreviate(excluded.Entry, 64) + "' (excludes[" + excluded.Index + "]) " +
                        "matches '" + Abbreviate(value.Trim(), 64) + "'. An excluded process is never proxied and " +
                        "stops child-process inheritance, so includeChildren has no effect for this application: " +
                        "its child processes go to the catch-all or connect directly. Remove or narrow the " +
                        "exclusion (exclusion names match any part of the file name, so 'code' also excludes codex.exe).",
                        RulePath(ruleIndex) + ".appNames[" + appIndex + "]",
                        ruleIndex));
                }
            }
        }

        /// <summary>
        /// The engine's exclusion test (match_exclusion_entry in app_match_pattern.h) for one
        /// process: a path pattern against the whole path, another path-form entry as a substring
        /// of the path, and a name as a substring of the file name.
        /// </summary>
        private static bool ExclusionMatches(string entry, string name, string path)
        {
            entry = ApplicationMatchPattern.Normalize(entry);
            if (ApplicationMatchPattern.IsPathPattern(entry))
                return ApplicationMatchPattern.IsMatch(entry, path);
            if (ApplicationMatchPattern.IsPathForm(entry))
                return path.IndexOf(entry, StringComparison.OrdinalIgnoreCase) >= 0;
            return name.IndexOf(entry, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>
        /// Processes an application entry certainly matches, for the exclusion test: a name entry
        /// matches "name.exe" (in folders the entry does not tell, so a few different ones are used
        /// and an exclusion must match them all); a file path matches that path; a
        /// pattern that only names a file ("**\codex.exe") matches that file anywhere. A folder or
        /// other pattern names no file, so it gives none.
        /// </summary>
        private static IList<(string Name, string Path)> RepresentativeProcesses(string entry)
        {
            var result = new List<(string Name, string Path)>();
            entry = ApplicationMatchPattern.Normalize(entry);
            IEnumerable<string> fileNames;
            if (!ApplicationMatchPattern.IsPathForm(entry))
            {
                fileNames = new[]
                {
                    entry.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? entry : entry + ".exe"
                };
            }
            else if (ApplicationMatchPattern.IsPathPattern(entry))
            {
                var fileName = FileNameOf(entry);
                if (!IsFileNameOnlyPattern(entry) || ApplicationMatchPattern.HasWildcard(fileName))
                    return result;
                fileNames = new[] { fileName };
            }
            else
            {
                var plain = ApplicationMatchPattern.WithoutLongPathPrefix(entry);
                var fileName = FileNameOf(plain);
                if (!fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                    plain.EndsWith(@"\", StringComparison.Ordinal))
                    return result;
                if (IsAnchoredLiteralPath(plain))
                {
                    result.Add((fileName, plain));
                }
                else
                {
                    foreach (var folder in ProbeFolders)
                        result.Add((fileName, folder + plain.TrimStart('\\')));
                }
                return result;
            }

            foreach (var fileName in fileNames)
            {
                foreach (var folder in ProbeFolders)
                    result.Add((fileName, folder + fileName));
            }
            return result;
        }

        /// <summary>
        /// Folders on different drives and depths: an exclusion that matches the same file in all
        /// of them does not depend on where the program is installed.
        /// </summary>
        private static readonly string[] ProbeFolders = { @"C:\a\", @"D:\bb\cc\", @"E:\" };

        /// <summary>
        /// The file name (lower-case, without ".exe") of the first shell or terminal host in
        /// ChainShellAndLauncherPaths that a path-form exclusion matches, or null. A path pattern
        /// must match the whole path; any other path-form entry is a substring of it. Each
        /// location is tried on the entry's drive when the entry starts with one.
        /// </summary>
        private static string ShellPathMatchedByExclusion(string entry)
        {
            return MatchedKnownLocation(entry, ChainShellAndLauncherPaths);
        }

        /// <summary>
        /// The file name (lower-case, without ".exe") of the first of the given locations that a
        /// path-form entry matches, or null. Shared by the exclusion check and the includeChildren
        /// broad-root check.
        /// </summary>
        private static string MatchedKnownLocation(string entry, IEnumerable<string> locations)
        {
            var normalized = ApplicationMatchPattern.Normalize(entry);
            var pattern = ApplicationMatchPattern.IsPathPattern(normalized);
            var drive = normalized.Length >= 2 && normalized[1] == ':' && char.IsLetter(normalized[0])
                ? normalized.Substring(0, 2)
                : null;
            foreach (var location in locations)
            {
                var path = drive == null ? location : drive + location.Substring(2);
                var matches = pattern
                    ? ApplicationMatchPattern.IsMatch(normalized, path)
                    : path.IndexOf(normalized, StringComparison.OrdinalIgnoreCase) >= 0;
                if (!matches)
                    continue;
                // Not System.IO.Path: these are Windows paths on any platform the validator runs on.
                var name = path.Substring(path.LastIndexOf('\\') + 1);
                return name.Substring(0, name.Length - ".exe".Length).ToLowerInvariant();
            }
            return null;
        }

        /// <summary>
        /// The executable name an entry matches, without a trailing ".exe", or null for a pattern
        /// with a wildcard in its file name.
        /// </summary>
        private static string IncludeChildrenRootName(string entry)
        {
            var name = entry.Trim();
            var separator = name.LastIndexOfAny(new[] { '\\', '/' });
            if (separator >= 0)
                name = name.Substring(separator + 1);
            if (name.Length == 0 || name.IndexOfAny(new[] { '*', '?' }) >= 0)
                return null;
            if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                name = name.Substring(0, name.Length - 4);
            return name;
        }

        /// <summary>
        /// Reports entries that can never match a process, and a warning when a legacy '/'
        /// will now be treated as '\'. The code prefix is "APP" for an application match
        /// and "EXCLUSION" for an exclusion.
        /// </summary>
        private static void ValidateMatchPattern(
            string value,
            string codePrefix,
            string path,
            int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            if (value.IndexOf('/') >= 0)
            {
                var slashCode = codePrefix == "APP" ? "APP_MATCH_SLASH_NORMALIZED" : "EXCLUSION_SLASH_NORMALIZED";
                var breadth = BreadthOf(value, out var skipsDriveRoot);
                if (breadth != EntryBreadth.Narrow)
                {
                    // Before 2.9.0 a '/' entry matched nothing. "C:/", "/", "C:/**", and "**/*" now
                    // match every program on a drive, or every program, which can silently exclude or
                    // proxy far more than before.
                    issues.Add(Warning(
                        slashCode + "_BROAD",
                        "This entry contains '/', which is now treated as '\\'. Earlier versions matched nothing with it, " +
                        "but it now matches " + DescribeBreadth(breadth, skipsDriveRoot, false) + " " +
                        (codePrefix == "APP" ? "and proxies them." : "and keeps them out of the proxy.") +
                        " Remove the entry unless that is intended.",
                        path,
                        ruleIndex));
                }
                else if (!EntryCannotMatch(value))
                {
                    // An entry that never matches gets its own warning below instead.
                    // Logged as a warning. The service writes validation warnings before it
                    // applies the configured log level, so they appear even at logLevel Error.
                    issues.Add(Warning(
                        slashCode,
                        "This entry contains '/'. '/' is now treated as '\\', so the entry matches paths that use backslashes. " +
                        "It is kept in the file as typed.",
                        path,
                        ruleIndex));
                }
            }
            else if (ApplicationMatchPattern.IsPathPattern(value))
            {
                // Patterns are new in 2.9.0 (earlier versions treated "C:\**" as a substring that
                // matched nothing). One such as "**\*", "?:\**", or "C:\**" reaches every program,
                // or every program on a drive: an exclusion like that silently keeps them all out
                // of the proxy, and an application entry proxies them all.
                var breadth = BreadthOf(value, out var skipsDriveRoot);
                if (breadth != EntryBreadth.Narrow)
                {
                    var scope = "This pattern matches " + DescribeBreadth(breadth, skipsDriveRoot, true);
                    if (codePrefix == "APP")
                    {
                        issues.Add(Info(
                            "APP_PATTERN_BROAD",
                            scope + ", so this rule proxies all of them. Narrow it if only some applications should be proxied.",
                            path,
                            ruleIndex));
                    }
                    else
                    {
                        issues.Add(Warning(
                            "EXCLUSION_PATTERN_BROAD",
                            scope + ", so it keeps all of them out of the proxy. Narrow it or remove it unless that is intended.",
                            path,
                            ruleIndex));
                    }
                }
            }

            if (PatternHasSurroundingWhitespace(value))
            {
                issues.Add(Warning(
                    codePrefix + "_PATTERN_SURROUNDING_WHITESPACE",
                    "Leading or trailing whitespace is part of this path pattern, so it never matches. Remove the extra spaces.",
                    path,
                    ruleIndex));
            }
            else if (PlainPathHasLeadingWhitespaceBeforeAnchor(value))
            {
                issues.Add(Warning(
                    codePrefix + "_PATH_LEADING_WHITESPACE",
                    "This path starts with whitespace before its drive or share. Executable paths never do, so this " +
                    "entry never matches. Remove the leading spaces.",
                    path,
                    ruleIndex));
            }
            else if (codePrefix == "APP" && !ApplicationMatchPattern.IsPathForm(value) &&
                     value.Length > 0 && char.IsWhiteSpace(value[value.Length - 1]) &&
                     !ApplicationMatchPattern.IsNameWithWildcard(value.Trim()))
            {
                issues.Add(Warning(
                    "APP_NAME_TRAILING_WHITESPACE",
                    "Trailing whitespace is part of the entry. Windows file names cannot end with a space, so \"" +
                    value + "\" matches only a file with spaces before its extension, such as \"" +
                    value.TrimEnd() + " .exe\". Remove the extra spaces if they are not intended.",
                    path,
                    ruleIndex));
            }

            if (ApplicationMatchPattern.IsNameWithWildcard(value.Trim()))
            {
                var suggestion = SuggestedPatternForName(value.Trim(), codePrefix == "APP");
                string advice;
                if (suggestion != null)
                    advice = "Use " + suggestion + " to match it in any folder" +
                             (codePrefix == "APP" ? ", or an empty string to match every application." : ".");
                else if (codePrefix == "APP")
                    advice = "Name the applications to proxy instead, or use an empty string to match every application.";
                else
                    advice = "An exclusion that matched every name would keep every program out of the proxy; " +
                             "name the programs to exclude instead.";
                issues.Add(Warning(
                    codePrefix + "_NAME_WILDCARD_UNSUPPORTED",
                    "Wildcards work only in path patterns (entries containing \\ or /), so this entry never matches. " +
                    advice,
                    path,
                    ruleIndex));
            }
            else if (ApplicationMatchPattern.IsPathPattern(value))
            {
                // Surrounding whitespace is reported above; judge the rest of the pattern without it.
                value = value.Trim();
                if (!ApplicationMatchPattern.IsAnchored(value))
                {
                    issues.Add(Warning(
                        codePrefix + "_PATTERN_NOT_ANCHORED",
                        "A path pattern is matched against the whole executable path, so it must start with a drive " +
                        "(C:\\...), a share (\\\\server\\share\\... or \\**\\...), or **\\, without a \\\\?\\ prefix. " +
                        "As written it never matches." +
                        (LooksLikePartOfALongPathPrefix(value)
                            ? " Before 2.9.0 an entry with '?' was a plain substring; to match part of a long path " +
                              "such as \\\\?\\UNC\\server\\..., write it starting with the whole \\\\?\\ prefix."
                            : string.Empty),
                        path,
                        ruleIndex));
                }

                if (HasDotSegment(value))
                {
                    issues.Add(Warning(
                        codePrefix + "_PATTERN_DOT_SEGMENT",
                        "This path pattern contains a '.' or '..' folder. Windows reports executable paths without " +
                        "them, so it never matches. Write the folder path out in full instead.",
                        path,
                        ruleIndex));
                }

                if (ApplicationMatchPattern.HasNonUncEmptySegment(value))
                {
                    issues.Add(Warning(
                        codePrefix + "_PATTERN_EMPTY_SEGMENT",
                        "This path pattern contains an empty folder name (a doubled, leading, or trailing separator) " +
                        "and never matches a real executable path.",
                        path,
                        ruleIndex));
                }

                // A pattern matches the whole file name, unlike a name entry ("chrome" matches
                // chrome.exe), so "**\chrome" matches only a file named exactly "chrome".
                var segments = ApplicationMatchPattern.SplitSegments(ApplicationMatchPattern.Normalize(value));
                var fileName = segments[segments.Length - 1];
                if (fileName.Length > 0 && fileName != "." && fileName != ".." &&
                    !ApplicationMatchPattern.HasWildcard(fileName) && fileName.IndexOf('.') < 0)
                {
                    segments[segments.Length - 1] = fileName + ".exe";
                    issues.Add(Warning(
                        codePrefix + "_PATTERN_NO_EXTENSION",
                        "A path pattern must match the whole file name, extension included, so \"" + fileName +
                        "\" matches only a file named exactly that, not " + fileName + ".exe. Use " +
                        string.Join("\\", segments) + " to match the program.",
                        path,
                        ruleIndex));
                }
            }
        }

        /// <summary>
        /// A path pattern with the meaning a wildcard name entry was probably given. A pattern must
        /// match the whole file name, extension included: an application name such as "chrom?"
        /// becomes "**\chrom?.exe", and an exclusion, which matches part of a name, becomes
        /// "**\*proxy*" for "*proxy". A name that already ends in '*' or has an extension is kept.
        /// A suggestion that would match every program is never offered: for an exclusion the
        /// whole-name form is tried instead ("x*" becomes "**\x*", since "**\*x*" would match every
        /// ".exe"), and null is returned when that is broad too ("*", "*.exe").
        /// </summary>
        private static string SuggestedPatternForName(string name, bool isApplicationMatch)
        {
            if (name.Trim('*').Length == 0)
                return null;
            var wholeName = name.EndsWith("*", StringComparison.Ordinal) || name.IndexOf('.') >= 0
                ? "**\\" + name
                : "**\\" + name + ".exe";
            var candidates = isApplicationMatch
                ? new[] { wholeName }
                : new[] { "**\\*" + name.Trim('*') + "*", wholeName };
            foreach (var candidate in candidates)
            {
                if (BreadthOf(candidate) == EntryBreadth.Narrow)
                    return candidate;
            }

            return null;
        }

        /// <summary>
        /// True when an application match or exclusion can never match a process, so it must
        /// not participate in overlap or shadowing reports.
        /// </summary>
        private static bool EntryCannotMatch(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return true;
            if (PatternHasSurroundingWhitespace(value) || PlainPathHasLeadingWhitespaceBeforeAnchor(value))
                return true;
            if (ApplicationMatchPattern.IsNameWithWildcard(value))
                return true;
            if (!ApplicationMatchPattern.IsPathPattern(value))
                return false;
            return !ApplicationMatchPattern.IsAnchored(value) ||
                   ApplicationMatchPattern.HasNonUncEmptySegment(value) ||
                   HasDotSegment(value);
        }

        private enum EntryBreadth
        {
            Narrow,
            Drive,
            Everything
        }

        /// <summary>
        /// How much of the file system a (normalized) entry covers. A plain substring "\" or ":\"
        /// occurs in every executable path (":\" in every drive path), and "C:\" in every one on
        /// drive C:. A pattern covers everything when it reaches every folder with a file name that
        /// singles out no application ("**\*", "?:\**", "**\*.exe"), and a drive when it does so
        /// below a literal drive ("C:\**").
        /// </summary>
        private static EntryBreadth BreadthOf(string value)
        {
            return BreadthOf(value, out _);
        }

        /// <summary>
        /// <see cref="BreadthOf(string)"/>, also telling whether a broad pattern skips programs
        /// directly in a drive root ("?:\*\**" reaches every program in a folder, but not C:\x.exe).
        /// </summary>
        private static EntryBreadth BreadthOf(string value, out bool skipsDriveRoot)
        {
            skipsDriveRoot = false;
            var normalized = ApplicationMatchPattern.Normalize(value);
            if (ApplicationMatchPattern.IsPathPattern(normalized))
            {
                if (ReachesEveryProgram(normalized))
                {
                    skipsDriveRoot = !ApplicationMatchPattern.CoversAnyFolder(normalized);
                    return EntryBreadth.Everything;
                }
                // A literal drive ("C:", or after leading "**" segments) in place of any drive.
                var segments = ApplicationMatchPattern.SplitSegments(normalized);
                var headIndex = 0;
                while (headIndex < segments.Length - 1 && segments[headIndex] == ApplicationMatchPattern.Globstar)
                    headIndex++;
                // "C*" after "**" also matches folders such as "Common", so it is not a drive.
                // A first segment "C*" can only be a drive letter on a real executable path.
                if (MatchesExactlyOneDrive(segments[headIndex]) &&
                    (segments[headIndex].IndexOf(':') >= 0 || headIndex == 0))
                {
                    segments[headIndex] = "*:";
                    var anyDrive = string.Join("\\", segments);
                    if (ReachesEveryProgram(anyDrive))
                    {
                        skipsDriveRoot = !ApplicationMatchPattern.CoversAnyFolder(anyDrive);
                        return EntryBreadth.Drive;
                    }
                }
                return EntryBreadth.Narrow;
            }

            if (normalized == "\\" || normalized == ":\\")
                return EntryBreadth.Everything;
            return normalized.Length == 3 && char.IsLetter(normalized[0]) && normalized[1] == ':' && normalized[2] == '\\'
                ? EntryBreadth.Drive
                : EntryBreadth.Narrow;
        }

        /// <summary>
        /// True when a path pattern has a "." or ".." segment ("C:\A\..\B\*.exe"). Executable
        /// paths are reported fully resolved, so such a pattern never matches.
        /// </summary>
        private static bool HasDotSegment(string value)
        {
            return ApplicationMatchPattern.SplitSegments(ApplicationMatchPattern.Normalize(value.Trim()))
                .Any(segment => segment == "." || segment == "..");
        }

        /// <summary>
        /// True when an entry has a "?" or "??" folder, as in part of a "\\?\" or "\??\" prefix
        /// ("?\UNC\", "\\?"). Before 2.9.0 such an entry was a substring of a long path.
        /// </summary>
        private static bool LooksLikePartOfALongPathPrefix(string value)
        {
            return ApplicationMatchPattern.SplitSegments(ApplicationMatchPattern.Normalize(value))
                .Any(segment => segment == "?" || segment == "??");
        }

        /// <summary>
        /// True when a segment matches exactly one drive ("C:", "c:", "C*", "C?", "C:*"), so a
        /// pattern that starts with it is judged as covering that drive.
        /// </summary>
        private static bool MatchesExactlyOneDrive(string segment)
        {
            var count = 0;
            for (var letter = 'A'; letter <= 'Z'; letter++)
            {
                if (ApplicationMatchPattern.SegmentMatches(segment, letter + ":") && ++count > 1)
                    return false;
            }

            return count == 1;
        }

        /// <summary>
        /// What a broad entry matches, for messages: "every program", "every program on that
        /// drive", or, for a pattern that skips programs directly in a drive root, "every program
        /// in a folder" (on that drive).
        /// </summary>
        private static string DescribeBreadth(EntryBreadth breadth, bool skipsDriveRoot, bool nameEveryDrive)
        {
            return "every program" +
                   (skipsDriveRoot ? " in a folder" : string.Empty) +
                   (breadth == EntryBreadth.Drive ? " on that drive"
                       : nameEveryDrive ? " on every drive" : string.Empty) +
                   (skipsDriveRoot ? " (all but those directly in a drive root)" : string.Empty);
        }

        private static bool ReachesEveryProgram(string pattern)
        {
            var segments = ApplicationMatchPattern.SplitSegments(pattern);
            // A pattern that skips only programs directly in a drive root ("?:\*\**") still keeps
            // nearly every installed program in or out of the proxy, so it counts as broad.
            return ApplicationMatchPattern.CoversAnyFolderBelowDriveRoot(pattern) &&
                   !NamesAnApplication(segments[segments.Length - 1]);
        }

        /// <summary>
        /// True when a plain path entry is a drive or share path ("C:\Tools\", "\\server\") preceded
        /// by whitespace. Matched as a substring, " C:\Tools\" never occurs in an executable path.
        /// </summary>
        private static bool PlainPathHasLeadingWhitespaceBeforeAnchor(string value)
        {
            if (string.IsNullOrEmpty(value) || !char.IsWhiteSpace(value[0]) ||
                !ApplicationMatchPattern.IsPathForm(value) || ApplicationMatchPattern.IsPathPattern(value))
                return false;
            return IsAnchoredLiteralPath(ApplicationMatchPattern.Normalize(value).TrimStart());
        }

        /// <summary>
        /// True when a path pattern has leading or trailing whitespace. A pattern must match the
        /// whole path, and no drive, share, or file name in one starts or ends with a space, so it
        /// never matches. Plain path entries and "excludes" names are substrings whose spaces are
        /// matched as written (" (x86)\Steam\" is found in "C:\Program Files (x86)\Steam\steam.exe"),
        /// and a file name may start with a space, so those are not reported.
        /// </summary>
        private static bool PatternHasSurroundingWhitespace(string value)
        {
            return value != value.Trim() && ApplicationMatchPattern.IsPathPattern(value);
        }

        private static void ValidateProtocols(
            IList<string> protocols,
            string prefix,
            int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            if (protocols == null)
                return; // Omitted means both for backward compatibility.
            if (protocols.Count == 0)
            {
                issues.Add(Warning(
                    "PROTOCOLS_EMPTY_LEGACY",
                    "An explicit empty protocol list is treated as TCP and UDP for compatibility. Newly edited rules should select at least one protocol.",
                    prefix + ".supportedProtocols",
                    ruleIndex));
                return;
            }

            for (var index = 0; index < protocols.Count; index++)
            {
                var value = protocols[index];
                if (!string.Equals(value, "TCP", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(value, "UDP", StringComparison.OrdinalIgnoreCase))
                {
                    issues.Add(Error(
                        "PROTOCOL_UNKNOWN",
                        "Only TCP and UDP are valid protocol values; an unknown value must not silently enable both protocols.",
                        prefix + ".supportedProtocols[" + index + "]",
                        ruleIndex));
                }
            }
        }

        private static void ValidateAddressFamilies(
            IList<string> families,
            string prefix,
            int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            if (families == null)
                return; // Omitted means both.
            if (families.Count == 0)
            {
                issues.Add(Error(
                    "ADDRESS_FAMILIES_EMPTY",
                    "Select IPv4, IPv6, or both; omit the property to retain the legacy both-families default.",
                    prefix + ".supportedAddressFamilies",
                    ruleIndex));
                return;
            }

            for (var index = 0; index < families.Count; index++)
            {
                var value = families[index];
                if (!string.Equals(value, "IPv4", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(value, "IPv6", StringComparison.OrdinalIgnoreCase))
                {
                    issues.Add(Error(
                        "ADDRESS_FAMILY_UNKNOWN",
                        "Only IPv4 and IPv6 are valid address-family values.",
                        prefix + ".supportedAddressFamilies[" + index + "]",
                        ruleIndex));
                }
            }
        }

        private static void ValidateTransportAndTls(
            ProxyRule rule,
            string prefix,
            int? ruleIndex,
            ICollection<ValidationIssue> issues)
        {
            string transport;
            if (!ConfigurationNormalizer.TryGetCanonicalTransport(rule.Socks5Transport, out transport))
            {
                issues.Add(Error(
                    "TRANSPORT_UNKNOWN",
                    "The SOCKS5 transport must be TCP or TLS.",
                    prefix + ".socks5Transport",
                    ruleIndex));
                return;
            }

            if (transport != "TLS")
                return;

            if (!string.IsNullOrWhiteSpace(rule.TlsPinnedSha256))
            {
                var fingerprint = ConfigurationNormalizer.NormalizeFingerprint(rule.TlsPinnedSha256);
                if (fingerprint.Length != 64 || !fingerprint.All(Uri.IsHexDigit))
                {
                    issues.Add(Error(
                        "TLS_PIN_INVALID",
                        "The certificate pin must contain exactly 64 hexadecimal SHA-256 characters after separators are removed.",
                        prefix + ".tlsPinnedSha256",
                        ruleIndex));
                }
            }

            if (rule.TlsAllowInvalidCertificate)
            {
                var hasPin = !string.IsNullOrWhiteSpace(rule.TlsPinnedSha256);
                issues.Add(Warning(
                    hasPin ? "TLS_INVALID_CERTIFICATE_ALLOWED" : "TLS_IDENTITY_VERIFICATION_DISABLED",
                    hasPin
                        ? "Normal TLS certificate validation is disabled. The configured certificate pin remains the identity check."
                        : "Invalid TLS certificates are allowed without a pin. Upstream identity verification is completely disabled.",
                    prefix + ".tlsAllowInvalidCertificate",
                    ruleIndex));
            }
        }

        private static void ValidateCatchAllOrdering(IList<ProxyRule> rules, ICollection<ValidationIssue> issues)
        {
            // Disabled rules are skipped at startup, so only enabled rules can shadow or be shadowed.
            var enabledIndexes = new List<int>();
            for (var index = 0; index < rules.Count; index++)
            {
                if (IsEnabled(rules[index]))
                    enabledIndexes.Add(index);
            }

            // While a rule inherits (an enabled includeChildren rule with a real entry), the engine
            // applies the catch-all after every direct and inherited match, wherever it is; it
            // returns to its position when process tracking is unavailable at runtime.
            var inheritanceActive = UsesInheritance(rules);
            var catchAllNotLastMessage = CatchAllNotLastMessage(inheritanceActive);

            var catchAllRules = new List<int>();
            for (var position = 0; position < enabledIndexes.Count; position++)
            {
                var index = enabledIndexes[position];
                var rule = rules[index];
                if (rule.AppNames != null && rule.AppNames.Contains(string.Empty))
                {
                    catchAllRules.Add(index);
                    if (position < enabledIndexes.Count - 1)
                    {
                        issues.Add(Warning(
                            "CATCH_ALL_NOT_LAST",
                            catchAllNotLastMessage,
                            RulePath(index) + ".appNames",
                            index));
                    }
                }
            }

            if (catchAllRules.Count > 1)
            {
                foreach (var index in catchAllRules.Skip(1))
                {
                    issues.Add(Warning(
                        "MULTIPLE_CATCH_ALL_RULES",
                        "Multiple catch-all rules are configured; only the first effective catch-all can be reached.",
                        RulePath(index) + ".appNames",
                        index));
                }
            }
        }

        private static void ValidateApplicationOverlap(IList<ProxyRule> rules, ICollection<ValidationIssue> issues)
        {
            var previous = new List<ApplicationMatch>();
            for (var ruleIndex = 0; ruleIndex < rules.Count; ruleIndex++)
            {
                var rule = rules[ruleIndex];
                if (!IsEnabled(rule) || rule.AppNames == null)
                    continue;

                var currentRuleMatches = new List<ApplicationMatch>();

                for (var appIndex = 0; appIndex < rule.AppNames.Count; appIndex++)
                {
                    var value = rule.AppNames[appIndex];
                    if (string.IsNullOrWhiteSpace(value) || EntryCannotMatch(value))
                        continue;

                    var shadowingMatch = previous.FirstOrDefault(item => MatchesOverlap(item.Value, value));
                    if (shadowingMatch != null)
                    {
                        issues.Add(Warning(
                            "APP_MATCH_SHADOWED",
                            "This application match overlaps an earlier match in rule " +
                            (shadowingMatch.RuleIndex + 1) + "; the earlier rule wins." +
                            (rule.IncludeChildren
                                ? (rules[shadowingMatch.RuleIndex] != null && rules[shadowingMatch.RuleIndex].IncludeChildren
                                    ? " includeChildren on this rule does not apply to that application's child processes: " +
                                      "they inherit through rule " + (shadowingMatch.RuleIndex + 1) +
                                      "'s includeChildren, using its proxy. If they should use this rule's proxy, move " +
                                      "this rule before rule " + (shadowingMatch.RuleIndex + 1) + "."
                                    : " includeChildren on this rule does not apply to that application's child processes " +
                                      "either: only the rule that routes a process passes its child processes on.")
                                : string.Empty),
                            RulePath(ruleIndex) + ".appNames[" + appIndex + "]",
                            ruleIndex));
                    }

                    currentRuleMatches.Add(new ApplicationMatch(ruleIndex, value));
                }

                // Duplicate matches within one rule are diagnosed separately by
                // ValidateApplications. Only prior rules can win because of ordering.
                previous.AddRange(currentRuleMatches);
            }
        }

        private static bool MatchesOverlap(string left, string right)
        {
            left = ApplicationMatchPattern.Normalize(left);
            right = ApplicationMatchPattern.Normalize(right);
            if (string.Equals(left, right, StringComparison.OrdinalIgnoreCase))
                return true;

            var leftIsPath = ApplicationMatchPattern.IsPathForm(left);
            var rightIsPath = ApplicationMatchPattern.IsPathForm(right);
            var leftIsPattern = ApplicationMatchPattern.IsPathPattern(left);
            var rightIsPattern = ApplicationMatchPattern.IsPathPattern(right);
            if (leftIsPattern || rightIsPattern)
            {
                var pattern = leftIsPattern ? left : right;
                var other = leftIsPattern ? right : left;
                var otherIsPath = leftIsPattern ? rightIsPath : leftIsPath;
                return otherIsPath
                    ? PatternOverlapsPath(pattern, other, ApplicationMatchPattern.IsPathPattern(other))
                    : PatternOverlapsName(pattern, other);
            }
            if (leftIsPath && rightIsPath)
            {
                // Either may be written with a "\\?\" prefix that the other omits; the rest of
                // a prefixed entry ("C:\Games\" or "UNC\server\") is what occurs in the path.
                // Both can match one process: a program started through a "\\?\" path has its
                // path reported with that prefix, which contains both substrings.
                var leftPath = left.Substring(ApplicationMatchPattern.LongPathPrefixLength(left));
                var rightPath = right.Substring(ApplicationMatchPattern.LongPathPrefixLength(right));
                if (leftPath.IndexOf(rightPath, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    rightPath.IndexOf(leftPath, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
                // A drive-wide entry ("C:\", "\") is in every path on that drive, so it reaches an
                // entry that is not tied to a drive or share ("\Codex\codex.exe"), as it reaches a name.
                return (BreadthOf(left) != EntryBreadth.Narrow && !IsAnchoredLiteralPath(rightPath)) ||
                       (BreadthOf(right) != EntryBreadth.Narrow && !IsAnchoredLiteralPath(leftPath));
            }
            if (leftIsPath || rightIsPath)
            {
                var pathValue = leftIsPath ? left : right;
                var nameValue = leftIsPath ? right : left;
                // "\" and ":\" occur in every executable path, and "C:\" in every one on drive C:,
                // so they reach every named application there, as "C:\**" does.
                if (BreadthOf(pathValue) != EntryBreadth.Narrow)
                    return true;
                var pathTail = GetPathTail(pathValue);
                // A path to a script, installer or library ("C:\npm\codex.cmd") is no process, so
                // a name entry matches it only when it is that file name itself.
                if (HasFileExtension(pathTail))
                    return string.Equals(pathTail, nameValue, StringComparison.OrdinalIgnoreCase);
                return !string.IsNullOrEmpty(pathTail) && NameMatchesOverlap(pathTail, nameValue);
            }

            return NameMatchesOverlap(left, right);
        }

        /// <summary>
        /// INCLUDE_CHILDREN_MAY_BE_SHADOWED: an earlier enabled rule has a folder, path or pattern
        /// entry that may match the application of a later enabled includeChildren rule. Whether it
        /// does depends on where the application is installed, which the validator cannot know, so
        /// APP_MATCH_SHADOWED stays silent. If the earlier rule does match the application, it
        /// routes it, and only the rule that routes a process passes its children on: they do not
        /// inherit from the later includeChildren rule.
        /// </summary>
        private static void ValidateIncludeChildrenMayBeShadowed(IList<ProxyRule> rules,
            ICollection<ValidationIssue> issues)
        {
            var previous = new List<ApplicationMatch>();
            for (var ruleIndex = 0; ruleIndex < rules.Count; ruleIndex++)
            {
                var rule = rules[ruleIndex];
                if (!IsEnabled(rule) || rule.AppNames == null)
                    continue;

                if (RuleUsesInheritance(rule))
                {
                    for (var appIndex = 0; appIndex < rule.AppNames.Count; appIndex++)
                    {
                        var value = rule.AppNames[appIndex];
                        if (string.IsNullOrWhiteSpace(value) || EntryCannotMatch(value))
                            continue;
                        if (previous.Any(item => MatchesOverlap(item.Value, value)))
                            continue; // reported as APP_MATCH_SHADOWED
                        var earlier = previous.FirstOrDefault(item =>
                            PathEntryMayContainApplication(item.Value, value));
                        if (earlier == null)
                            continue;
                        var earlierEntry = earlier.Value;
                        var earlierRuleIncludesChildren = rules[earlier.RuleIndex] != null &&
                                                          rules[earlier.RuleIndex].IncludeChildren;
                        issues.Add(Warning(
                            "INCLUDE_CHILDREN_MAY_BE_SHADOWED",
                            "'" + Abbreviate(earlierEntry, 64) + "' in earlier rule " + (earlier.RuleIndex + 1) +
                            " is a folder, path or pattern that may contain this application ('" +
                            Abbreviate(value.Trim(), 64) + "'). If the application is installed there, that rule " +
                            "routes it, and " +
                            (earlierRuleIncludesChildren
                                ? "its child processes inherit through that rule's includeChildren, using its proxy " +
                                  "instead of this rule's. If they should use this rule's proxy, move this rule " +
                                  "before rule " + (earlier.RuleIndex + 1) + "."
                                : "its child processes do not inherit from this rule's includeChildren. " +
                                  "Put includeChildren rules before folder rules."),
                            RulePath(ruleIndex) + ".appNames[" + appIndex + "]",
                            ruleIndex));
                    }
                }

                foreach (var value in rule.AppNames)
                {
                    if (!string.IsNullOrWhiteSpace(value) && !EntryCannotMatch(value))
                        previous.Add(new ApplicationMatch(ruleIndex, value));
                }
            }
        }

        /// <summary>
        /// Whether the path-form entry <paramref name="earlier"/> (a folder, a full path or a path
        /// pattern) may match a process that the entry <paramref name="application"/> matches,
        /// depending on where that application is installed. True when the entry's file-name part
        /// can be that application, or when the entry is a folder or ends in a "**" wildcard that
        /// reaches any file below it. False when the file-name part names another program (for
        /// example "C:\Tools\chrome.exe" or "C:\Games\*.dll").
        /// </summary>
        private static bool PathEntryMayContainApplication(string earlier, string application)
        {
            earlier = ApplicationMatchPattern.Normalize(earlier.Trim());
            application = ApplicationMatchPattern.Normalize(application.Trim());
            if (!ApplicationMatchPattern.IsPathForm(earlier) || application.Length == 0)
                return false;
            var name = application;
            // A name entry also matches "name.<extension>" ("codex" matches codex.exe); a file name
            // written in a path entry or pattern is the whole file name.
            var wholeFileName = false;
            if (ApplicationMatchPattern.IsPathForm(application))
            {
                // A file-name-only pattern ("**\codex.exe", the form SuggestedPatternForName
                // recommends) and a plain path that is not tied to a drive or share
                // ("\Codex\codex.exe") are compared by their file name. Other path entries are
                // compared with the earlier entry by APP_MATCH_SHADOWED.
                if (ApplicationMatchPattern.IsPathPattern(application))
                {
                    if (!IsFileNameOnlyPattern(application))
                        return false;
                    wholeFileName = true;
                }
                else
                {
                    if (IsAnchoredLiteralPath(ApplicationMatchPattern.WithoutLongPathPrefix(application)) ||
                        application.EndsWith(@"\", StringComparison.Ordinal))
                        return false;
                    wholeFileName = FileNameOf(application).EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
                }
                name = FileNameOf(application);
                if (!RootsMayShareAPath(earlier, application))
                    return false;
            }
            if (IsFolderLike(earlier))
                return true;

            var last = FileNameOf(earlier);
            if (wholeFileName || ApplicationMatchPattern.HasWildcard(name))
                return SegmentsCompatible(last, name);
            // A literal extension other than ".exe" ("*.dll", "setup.msi") names no program.
            if (NamesNoProgramByExtension(last, name))
                return false;
            // A dotted name ("codex.cli", "python3.12") also matches "name.<extension>".
            return ApplicationMatchPattern.HasWildcard(last)
                ? ApplicationMatchPattern.SegmentMatches(last, name) || SegmentMatchesStartOf(last, name + ".")
                : string.Equals(last, name, StringComparison.OrdinalIgnoreCase) ||
                  last.StartsWith(name + ".", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// False when the first segments of two path entries cannot be on one path: a share
        /// ("\\server\share\") against a drive ("?:\**\codex.exe", "D:\Tools\"), or two different
        /// drive letters. An entry that starts with neither is not restricted.
        /// </summary>
        private static bool RootsMayShareAPath(string left, string right)
        {
            var leftRoot = RootOf(left);
            var rightRoot = RootOf(right);
            if (leftRoot == null || rightRoot == null)
                return true;
            var leftIsShare = leftRoot == @"\\";
            var rightIsShare = rightRoot == @"\\";
            if (leftIsShare || rightIsShare)
                return leftIsShare && rightIsShare;
            return SegmentsCompatible(leftRoot, rightRoot);
        }

        /// <summary>
        /// The share marker ("\\") or the drive segment ("C:", "?:") an entry starts with, or null
        /// when it starts with neither (a folder name, a "**" segment, a relative path).
        /// </summary>
        private static string RootOf(string entry)
        {
            entry = ApplicationMatchPattern.WithoutLongPathPrefix(entry);
            if (entry.StartsWith(@"\\", StringComparison.Ordinal))
                return @"\\";
            var first = ApplicationMatchPattern.SplitSegments(entry).FirstOrDefault();
            return first != null && first.Length >= 2 && first[first.Length - 1] == ':' ? first : null;
        }

        /// <summary>
        /// A folder entry ("C:\Tools\", "\Steam"), or a pattern whose last segment is "**"
        /// ("C:\Tools\**", "C:\Tools\**\"), which matches every file below the folder.
        /// </summary>
        private static bool IsFolderLike(string entry)
        {
            if (entry.EndsWith(@"\", StringComparison.Ordinal))
                return true;
            if (ApplicationMatchPattern.IsPathPattern(entry))
                return ApplicationMatchPattern.IsAnyFolderSegment(FileNameOf(entry));
            // A plain path whose last segment does not end in ".exe" is taken as a folder, even when
            // that folder's name has dots ("C:\Users\me\.cargo", "C:\Tools\node-v20.10.0-win-x64"):
            // the engine finds it as a substring of the path, so it reaches the files below it. A
            // file with another known extension ("codex.cmd", "setup.msi") is a file.
            var last = FileNameOf(entry);
            return !last.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !HasFileExtension(last);
        }

        private static readonly HashSet<string> NonExecutableFileExtensions = new HashSet<string>(
            new[]
            {
                ".cmd", ".bat", ".ps1", ".psm1", ".msi", ".msp", ".msix", ".appx", ".dll", ".sys", ".ocx",
                ".cpl", ".msc", ".lnk", ".scr", ".vbs", ".wsf", ".jar", ".url",
            },
            StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Whether a file-name segment ends in the extension of a file that is not a folder and
        /// not an ".exe" program: scripts, installers, libraries and shortcuts. A leading dot alone
        /// (".cargo") and a version-like tail ("node-v20.10.0-win-x64") are folder names.
        /// </summary>
        private static bool HasFileExtension(string segment)
        {
            var dot = segment.LastIndexOf('.');
            return dot > 0 && NonExecutableFileExtensions.Contains(segment.Substring(dot));
        }

        /// <summary>
        /// Whether a path pattern and a file-name entry can match the same process. A pattern
        /// limited to some folders ("C:\Games\**", "C:\Games\*.exe") is not reported against a
        /// name unless its file-name part names that application: whether they overlap depends on
        /// where the application is installed.
        /// </summary>
        private static bool PatternOverlapsName(string pattern, string name)
        {
            if (ApplicationMatchPattern.HasWildcard(name))
                return false; // never matches (reported separately)

            var segments = ApplicationMatchPattern.SplitSegments(pattern);
            var last = segments[segments.Length - 1];
            var lastMatchesName = ApplicationMatchPattern.HasWildcard(last)
                // A name entry matches the name itself or any "name.<extension>" ("chrome" matches
                // chrome.exe and chrome.com), so "**\chrome.co?" overlaps "chrome".
                ? ApplicationMatchPattern.SegmentMatches(last, name) ||
                  SegmentMatchesStartOf(last, name + ".")
                // A literal file name must be the whole name, which a name entry matches when it
                // equals it or is its stem: "**\chrome.exe" overlaps "chrome", but "**\chrome"
                // does not overlap "chrome.exe".
                : string.Equals(last, name, StringComparison.OrdinalIgnoreCase) ||
                  last.StartsWith(name + ".", StringComparison.OrdinalIgnoreCase);
            if (!lastMatchesName)
                return false;
            // A literal extension other than ".exe" ("*.dll") names no program: a name entry such
            // as "codex" matches codex.exe (and a name with an extension only itself).
            if (NamesNoProgramByExtension(last, name))
                return false;

            // "**\*", "**\*.exe", "?:\**\chrome.exe" and similar patterns reach every folder. A
            // drive-only head such as "?:" does not reach a share; the warning assumes the
            // application runs from a drive letter, as nearly every installed program does.
            if (ApplicationMatchPattern.CoversAnyFolder(pattern))
                return true;
            // "C:\**" or "?:\*\**" reaches every program on a drive, or in a folder, so it also
            // catches a named application there.
            if (BreadthOf(pattern) != EntryBreadth.Narrow)
                return true;

            return NamesAnApplication(last);
        }

        /// <summary>
        /// Whether the file-name segment of a pattern has a literal extension other than ".exe",
        /// so it cannot be the program named by <paramref name="name"/> (unless the name entry
        /// itself carries that extension). A wildcard extension ("chrome.*", "chrome.co?") or a
        /// leading dot alone (".cargo", a folder name) does not count.
        /// </summary>
        private static bool NamesNoProgramByExtension(string segment, string name)
        {
            var dot = segment.LastIndexOf('.');
            if (dot <= 0 || dot == segment.Length - 1)
                return false;
            var extension = segment.Substring(dot);
            if (ApplicationMatchPattern.HasWildcard(extension) ||
                string.Equals(extension, ".exe", StringComparison.OrdinalIgnoreCase))
                return false;
            return name.IndexOf('.') < 0 ||
                   !name.EndsWith(extension, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Executable file names with nothing in common but ".exe". A file-name segment that
        /// matches all of them ("*", "*.exe", "*.ex?", "*e") matches nearly every program.
        /// </summary>
        private static readonly string[] UnrelatedExecutableNames = { "zz.exe", "Program_Name-1 x.exe", "A.EXE" };

        /// <summary>
        /// True when a file-name segment singles out an application ("chrome*.exe", "?.exe"):
        /// it does not match every one of a few unrelated executable names.
        /// </summary>
        private static bool NamesAnApplication(string segment)
        {
            return !UnrelatedExecutableNames.All(name => ApplicationMatchPattern.SegmentMatches(segment, name));
        }

        /// <summary>
        /// Whether a path pattern and another path entry (a pattern, or a plain path matched as a
        /// substring) can match the same executable path. This is a conservative estimate for a
        /// warning: the literal folders before the first wildcard must be compatible, and so must
        /// the last segments.
        /// </summary>
        private static bool PatternOverlapsPath(string pattern, string other, bool otherIsPattern)
        {
            // A pattern limited only by a file name ("**\chrome.exe") is compared with folder
            // entries the same way as a name entry: whether they overlap depends on where the
            // application is installed, so "C:\Games\**" and "**\chrome.exe" are not reported.
            if (IsFileNameOnlyPattern(pattern))
            {
                var name = FileNameOf(pattern);
                return otherIsPattern
                    ? PatternOverlapsFileName(other, name)
                    : PlainPathOverlapsFileName(other, name);
            }
            if (otherIsPattern && IsFileNameOnlyPattern(other))
                return PatternOverlapsFileName(pattern, FileNameOf(other));

            var patternSegments = ApplicationMatchPattern.SplitSegments(pattern);

            if (!otherIsPattern)
            {
                // The engine matches a pattern against a path without its "\\?\" prefix, so a
                // prefixed plain entry overlaps a pattern through a path reported with the prefix
                // (a program started through a "\\?\" path), where both match.
                other = ApplicationMatchPattern.WithoutLongPathPrefix(other);
                var literalSegments = ApplicationMatchPattern.SplitSegments(other);

                // A plain path is a substring match. An unanchored one can occur anywhere, so the
                // pattern must accept some path containing it. One that starts with a drive or a
                // share is found only at the start of a path. If it names an executable ("C:\Games\x.exe"),
                // the pattern must accept that path or a longer executable path that starts with it:
                // "C:\Tools\app.exec*" shares "C:\Tools\app.executor.exe" with "C:\Tools\app.exe".
                // Only paths ending in ".exe" are considered, so "C:\Games\*.dll" does not overlap
                // "C:\Games\x.exe" through "x.exe.dll". Otherwise the pattern must accept some path
                // that begins with it: "C:\Users\john.doe" is a folder prefix of
                // "C:\Users\john.doe\AppData\x.exe".
                if (!IsAnchoredLiteralPath(other))
                    return PatternAcceptsPathContaining(patternSegments, literalSegments);
                if (literalSegments[literalSegments.Length - 1].EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    return PatternAcceptsExecutableStartingWith(pattern, other, literalSegments);
                return PatternAcceptsPathStartingWith(patternSegments, literalSegments);
            }

            var otherSegments = ApplicationMatchPattern.SplitSegments(other);
            return LiteralPrefixesCompatible(LiteralPrefix(patternSegments), LiteralPrefix(otherSegments)) &&
                   PatternsMayShareAPath(patternSegments, otherSegments);
        }

        /// <summary>
        /// Whether a path pattern matches the executable path <paramref name="literal"/>, or a
        /// longer one ending in ".exe" that starts with it, as a plain path entry is found at the
        /// start of every such path: one with a longer file name ("x.exe" + "*.exe") or one below a
        /// folder whose name starts with the file name ("x.exe*" + "\**\*.exe").
        /// </summary>
        private static bool PatternAcceptsExecutableStartingWith(string pattern, string literal, string[] literalSegments)
        {
            if (ApplicationMatchPattern.IsMatch(pattern, literal))
                return true;
            var folders = string.Join("\\", literalSegments, 0, literalSegments.Length - 1);
            var name = literalSegments[literalSegments.Length - 1];
            return PatternOverlapsPath(pattern, folders + "\\" + name + "*.exe", true) ||
                   PatternOverlapsPath(pattern, folders + "\\" + name + "*\\**\\*.exe", true);
        }

        /// <summary>
        /// Whether a path pattern matches at least one path that starts with the literal
        /// <paramref name="prefix"/>: every prefix segment but the last is a whole path segment,
        /// and the last is the start of one (empty when the prefix ends with '\').
        /// </summary>
        private static bool PatternAcceptsPathStartingWith(string[] pattern, string[] prefix)
        {
            var memo = new bool?[pattern.Length + 1, prefix.Length];
            return PrefixAlignsFrom(pattern, 0, prefix, 0, memo);
        }

        private static bool PrefixAlignsFrom(string[] pattern, int i, string[] prefix, int j, bool?[,] memo)
        {
            var cached = memo[i, j];
            if (cached.HasValue)
                return cached.Value;

            bool result;
            if (i == pattern.Length)
            {
                result = false; // the path still has the prefix's segments left
            }
            else if (j == prefix.Length - 1)
            {
                // The last prefix segment can be extended, and later path segments can satisfy
                // whatever pattern remains.
                result = pattern[i] == ApplicationMatchPattern.Globstar ||
                         SegmentMatchesStartOf(pattern[i], prefix[j]);
            }
            else if (pattern[i] == ApplicationMatchPattern.Globstar)
            {
                result = PrefixAlignsFrom(pattern, i + 1, prefix, j, memo) ||
                         PrefixAlignsFrom(pattern, i, prefix, j + 1, memo);
            }
            else
            {
                result = ApplicationMatchPattern.SegmentMatches(pattern[i], prefix[j]) &&
                         PrefixAlignsFrom(pattern, i + 1, prefix, j + 1, memo);
            }

            memo[i, j] = result;
            return result;
        }

        /// <summary>
        /// Whether a path pattern matches at least one path that contains the literal
        /// <paramref name="literal"/> (split at '\'): its first segment ends a path segment, its last
        /// starts one, and those between are whole segments. "\Steam\" is in no path that
        /// "C:\Games\*.exe" matches.
        /// </summary>
        private static bool PatternAcceptsPathContaining(string[] pattern, string[] literal)
        {
            if (literal.Length < 2)
                return true; // not a path-form substring; nothing to align
            var memo = new bool?[pattern.Length + 1, literal.Length + 1];
            return ContainsFrom(pattern, 0, literal, 0, memo);
        }

        /// <param name="j">0 while the literal has not started; otherwise the index of the
        /// literal segment that must start the next path segment.</param>
        private static bool ContainsFrom(string[] pattern, int i, string[] literal, int j, bool?[,] memo)
        {
            var cached = memo[i, j];
            if (cached.HasValue)
                return cached.Value;

            bool result;
            if (i == pattern.Length)
            {
                result = false; // the literal has not ended within the path
            }
            else if (j == 0)
            {
                // Either this pattern segment comes before the literal, or the literal starts at
                // the end of the path segment it matches ("**" can also go on absorbing segments).
                var isGlobstar = pattern[i] == ApplicationMatchPattern.Globstar;
                result = ContainsFrom(pattern, i + 1, literal, 0, memo) ||
                         (isGlobstar
                             ? ContainsFrom(pattern, i, literal, 1, memo) || ContainsFrom(pattern, i + 1, literal, 1, memo)
                             : SegmentMatchesEndOf(pattern[i], literal[0]) && ContainsFrom(pattern, i + 1, literal, 1, memo));
            }
            else if (pattern[i] == ApplicationMatchPattern.Globstar)
            {
                // "**" may absorb the rest of the literal, or end before the next literal segment.
                result = j == literal.Length - 1 ||
                         ContainsFrom(pattern, i + 1, literal, j, memo) ||
                         ContainsFrom(pattern, i, literal, j + 1, memo);
            }
            else if (j == literal.Length - 1)
            {
                result = SegmentMatchesStartOf(pattern[i], literal[j]);
            }
            else
            {
                result = ApplicationMatchPattern.SegmentMatches(pattern[i], literal[j]) &&
                         ContainsFrom(pattern, i + 1, literal, j + 1, memo);
            }

            memo[i, j] = result;
            return result;
        }

        /// <summary>
        /// Whether a pattern segment matches some segment that ends with <paramref name="text"/>.
        /// </summary>
        private static bool SegmentMatchesEndOf(string pattern, string text)
        {
            var reversedPattern = new string(pattern.Reverse().ToArray());
            var reversedText = new string(text.Reverse().ToArray());
            return SegmentMatchesStartOf(reversedPattern, reversedText);
        }

        /// <summary>
        /// Whether a pattern segment matches some segment that starts with <paramref name="text"/>.
        /// </summary>
        private static bool SegmentMatchesStartOf(string pattern, string text)
        {
            var memo = new bool?[pattern.Length + 1, text.Length + 1];
            return SegmentStartFrom(pattern, 0, text, 0, memo);
        }

        private static bool SegmentStartFrom(string pattern, int p, string text, int t, bool?[,] memo)
        {
            var cached = memo[p, t];
            if (cached.HasValue)
                return cached.Value;

            bool result;
            if (t == text.Length)
                result = true; // the rest of the pattern can be satisfied by the rest of the segment
            else if (p == pattern.Length)
                result = false;
            else if (pattern[p] == '*')
                result = SegmentStartFrom(pattern, p + 1, text, t, memo) || SegmentStartFrom(pattern, p, text, t + 1, memo);
            else
                result = (pattern[p] == '?' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(text[t])) &&
                         SegmentStartFrom(pattern, p + 1, text, t + 1, memo);

            memo[p, t] = result;
            return result;
        }

        /// <summary>
        /// Whether two path patterns can match one common executable path. Consecutive segment
        /// alignment treats "**" as zero or more folders, which removes false overlap reports
        /// such as "C:\A\B\**" against "C:\A\*.exe". A final "**" matches one or more segments,
        /// as in the engine, so it is read as "**\*": "C:\Games\*\**" (programs in subfolders)
        /// does not share a path with "C:\Games\*.exe" (programs directly in C:\Games).
        /// </summary>
        private static bool PatternsMayShareAPath(string[] left, string[] right)
        {
            left = WithFinalGlobstarExpanded(left);
            right = WithFinalGlobstarExpanded(right);
            var memo = new bool?[left.Length + 1, right.Length + 1];
            return SegmentsMayAlign(left, 0, right, 0, memo);
        }

        private static bool SegmentsMayAlign(string[] left, int i, string[] right, int j, bool?[,] memo)
        {
            var cached = memo[i, j];
            if (cached.HasValue)
                return cached.Value;

            bool result;
            if (i == left.Length)
            {
                result = RemainingIsOnlyGlobstars(right, j);
            }
            else if (j == right.Length)
            {
                result = RemainingIsOnlyGlobstars(left, i);
            }
            else if (left[i] == ApplicationMatchPattern.Globstar)
            {
                result = SegmentsMayAlign(left, i + 1, right, j, memo) ||
                         SegmentsMayAlign(left, i, right, j + 1, memo);
            }
            else if (right[j] == ApplicationMatchPattern.Globstar)
            {
                result = SegmentsMayAlign(left, i, right, j + 1, memo) ||
                         SegmentsMayAlign(left, i + 1, right, j, memo);
            }
            else if (!SegmentsCompatible(left[i], right[j]))
            {
                result = false;
            }
            else
            {
                result = SegmentsMayAlign(left, i + 1, right, j + 1, memo);
            }

            memo[i, j] = result;
            return result;
        }

        private static string[] WithFinalGlobstarExpanded(string[] segments)
        {
            if (segments.Length == 0 || segments[segments.Length - 1] != ApplicationMatchPattern.Globstar)
                return segments;
            var expanded = new string[segments.Length + 1];
            Array.Copy(segments, expanded, segments.Length);
            expanded[segments.Length] = "*";
            return expanded;
        }

        private static bool RemainingIsOnlyGlobstars(string[] segments, int index)
        {
            for (; index < segments.Length; index++)
            {
                if (segments[index] != ApplicationMatchPattern.Globstar)
                    return false;
            }

            return true;
        }

        private static bool SegmentsCompatible(string left, string right)
        {
            if (ApplicationMatchPattern.HasWildcard(left) && ApplicationMatchPattern.HasWildcard(right))
                return WildcardSegmentsMayIntersect(left, right);
            if (ApplicationMatchPattern.HasWildcard(left))
                return ApplicationMatchPattern.SegmentMatches(left, right);
            if (ApplicationMatchPattern.HasWildcard(right))
                return ApplicationMatchPattern.SegmentMatches(right, left);
            return string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Whether two wildcard segments might match a common file or folder name. Only the
        /// literal text before the first wildcard and after the last one is compared, so
        /// "*.exe" and "*.dll" are disjoint while "a*" and "*b" may intersect.
        /// </summary>
        private static bool WildcardSegmentsMayIntersect(string left, string right)
        {
            var leftHead = left.Substring(0, left.IndexOfAny(new[] { '*', '?' }));
            var rightHead = right.Substring(0, right.IndexOfAny(new[] { '*', '?' }));
            if (!leftHead.StartsWith(rightHead, StringComparison.OrdinalIgnoreCase) &&
                !rightHead.StartsWith(leftHead, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            var leftTail = left.Substring(left.LastIndexOfAny(new[] { '*', '?' }) + 1);
            var rightTail = right.Substring(right.LastIndexOfAny(new[] { '*', '?' }) + 1);
            return leftTail.EndsWith(rightTail, StringComparison.OrdinalIgnoreCase) ||
                   rightTail.EndsWith(leftTail, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// True when a path pattern can stand in any folder and is limited only by a file name
        /// that names an application, such as "**\chrome.exe" or "?:\\**\\chrome*.exe".
        /// "**\\*" and "**\\*.exe" are not: they match nearly every program.
        /// </summary>
        private static bool IsFileNameOnlyPattern(string pattern)
        {
            if (!ApplicationMatchPattern.IsPathPattern(pattern) ||
                !ApplicationMatchPattern.CoversAnyFolder(pattern))
                return false;
            var name = FileNameOf(pattern);
            return name.Length > 0 && NamesAnApplication(name);
        }

        private static string FileNameOf(string pattern)
        {
            var segments = ApplicationMatchPattern.SplitSegments(ApplicationMatchPattern.Normalize(pattern));
            return segments.Length == 0 ? string.Empty : segments[segments.Length - 1];
        }

        /// <summary>
        /// Whether a path pattern overlaps a file-name segment, which may contain wildcards
        /// ("chrome*.exe"). A folder-limited pattern is not reported unless it is broad or its
        /// own file-name segment is compatible, matching the policy for name entries.
        /// </summary>
        private static bool PatternOverlapsFileName(string pattern, string fileName)
        {
            if (IsFileNameOnlyPattern(pattern))
                return SegmentsCompatible(FileNameOf(pattern), fileName);

            var segments = ApplicationMatchPattern.SplitSegments(ApplicationMatchPattern.Normalize(pattern));
            var last = segments[segments.Length - 1];
            if (!SegmentsCompatible(last, fileName))
                return false;
            if (ApplicationMatchPattern.CoversAnyFolder(pattern))
                return true;
            if (BreadthOf(pattern) != EntryBreadth.Narrow)
                return true;
            return NamesAnApplication(last);
        }

        /// <summary>
        /// The same rule as a file-name entry against a plain path, plus drive-wide substrings
        /// such as "C:\" (an empty tail would otherwise hide the overlap). A plain path is a
        /// substring, so its tail is only the start of a file name ("C:\Apps\chrome" shares
        /// C:\Apps\chrome.exe with "**\chrome*.exe"). A wildcard file-name segment is tested
        /// with <see cref="SegmentMatchesStartOf"/>; a literal one also overlaps when it starts
        /// with the tail ("**\chrome.exe" against "C:\Apps\chro").
        /// </summary>
        private static bool PlainPathOverlapsFileName(string path, string fileName)
        {
            if (BreadthOf(path) != EntryBreadth.Narrow)
                return true;
            var pathTail = GetPathTail(path);
            if (string.IsNullOrEmpty(pathTail))
                return false;
            return ApplicationMatchPattern.HasWildcard(fileName)
                ? SegmentMatchesStartOf(fileName, pathTail)
                : NameMatchesOverlap(pathTail, fileName) ||
                  fileName.StartsWith(pathTail, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsAnchoredLiteralPath(string value)
        {
            return value.StartsWith("\\\\", StringComparison.Ordinal) ||
                   (value.Length >= 3 && char.IsLetter(value[0]) && value[1] == ':' && value[2] == '\\');
        }

        /// <summary>The leading segments of an entry that contain no wildcard.</summary>
        private static IList<string> LiteralPrefix(string[] segments)
        {
            var prefix = new List<string>();
            foreach (var segment in segments)
            {
                if (ApplicationMatchPattern.HasWildcard(segment))
                    break;
                prefix.Add(segment);
            }
            return prefix;
        }

        /// <summary>Whether two lists of leading literal segments can describe the same path.</summary>
        private static bool LiteralPrefixesCompatible(IList<string> left, IList<string> right)
        {
            var common = Math.Min(left.Count, right.Count);
            for (var index = 0; index < common; index++)
            {
                if (!string.Equals(left[index], right[index], StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            return true;
        }

        private static bool NameMatchesOverlap(string left, string right)
        {
            return string.Equals(left, right, StringComparison.OrdinalIgnoreCase) ||
                   left.StartsWith(right + ".", StringComparison.OrdinalIgnoreCase) ||
                   right.StartsWith(left + ".", StringComparison.OrdinalIgnoreCase);
        }

        private static string GetPathTail(string value)
        {
            var lastSlash = Math.Max(value.LastIndexOf('/'), value.LastIndexOf('\\'));
            return lastSlash >= 0 && lastSlash < value.Length - 1
                ? value.Substring(lastSlash + 1)
                : lastSlash < 0 ? value : string.Empty;
        }

        private static void ValidateProxyIds(IList<ProxyRule> rules, DnsSettings dns, ICollection<ValidationIssue> issues)
        {
            // Earlier releases ignored a rule "id", so an id only stops the service when DNS Proxy
            // mode depends on it. Any other invalid or duplicate id is reported as a warning and has
            // no effect. An empty or whitespace id means no id, as the normalizer treats it.
            var referencedId = DnsConfiguration.GetReferencedProxyId(dns);
            var namedId = DnsConfiguration.GetNamedProxyId(dns);
            var seen = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var seenInvalid = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (var index = 0; index < rules.Count; index++)
            {
                var id = rules[index] == null ? null : rules[index].Id;
                if (string.IsNullOrWhiteSpace(id))
                    continue;

                var trimmed = id.Trim();
                var referenced = referencedId != null &&
                                 string.Equals(trimmed, referencedId, StringComparison.OrdinalIgnoreCase);
                var named = namedId != null &&
                            string.Equals(trimmed, namedId, StringComparison.OrdinalIgnoreCase);
                int firstIndex;
                if (!DnsConfiguration.IsValidProxyId(trimmed))
                {
                    // A repeated invalid id is reported against the first rule that has it, which is
                    // the rule the DNS proxy selector, the validator and the service resolve it to.
                    int? firstInvalidIndex = null;
                    if (seenInvalid.TryGetValue(trimmed, out firstIndex))
                        firstInvalidIndex = firstIndex;
                    else
                        seenInvalid.Add(trimmed, index);

                    var message = "A proxy id must contain 1 to " + DnsConfiguration.MaximumProxyIdLength +
                                  " letters, digits, '-', '_', or '.' characters.";
                    if (firstInvalidIndex.HasValue)
                        message += " Rule " + (firstInvalidIndex.Value + 1) + " has the same id.";
                    issues.Add(referenced
                        ? Error("PROXY_ID_INVALID",
                            message + (firstInvalidIndex.HasValue
                                ? " dns.proxyId refers to this id, so the DNS proxy would be ambiguous. Select the " +
                                  "intended rule as the DNS proxy again in the GUI, which assigns it a valid id, or " +
                                  "give the rules valid, unique ids and update dns.proxyId."
                                : " dns.proxyId refers to this id. Select the rule as the DNS proxy again in the GUI, " +
                                  "which assigns a valid id, or give the rule a valid id and update dns.proxyId."),
                            RulePath(index) + ".id",
                            index)
                        : Warning("PROXY_ID_INVALID",
                            message + UnusedIdConsequence(named, firstInvalidIndex),
                            RulePath(index) + ".id",
                            index));
                    continue;
                }

                if (seen.TryGetValue(trimmed, out firstIndex))
                {
                    var message = "The proxy id '" + trimmed + "' is already used by rule " + (firstIndex + 1) +
                                  "; proxy ids must be unique (case-insensitive).";
                    issues.Add(referenced
                        ? Error("PROXY_ID_DUPLICATE",
                            message + " dns.proxyId refers to this id, so the DNS proxy would be ambiguous. Select " +
                            "the intended rule as the DNS proxy again in the GUI, which assigns it a new id, or make " +
                            "the ids unique.",
                            RulePath(index) + ".id",
                            index)
                        : Warning("PROXY_ID_DUPLICATE",
                            message + UnusedIdConsequence(named, firstIndex),
                            RulePath(index) + ".id",
                            index));
                    continue;
                }

                seen.Add(trimmed, index);
            }
        }

        /// <param name="namedByDirectModeDns">dns.proxyId names the id while DNS is not in Proxy mode.</param>
        /// <param name="firstRuleWithId">The first rule with the same id when this rule repeats it;
        /// the DNS proxy selector shows, and Proxy mode would use, that rule.</param>
        private static string UnusedIdConsequence(bool namedByDirectModeDns, int? firstRuleWithId = null)
        {
            if (!namedByDirectModeDns)
                return " No DNS setting uses it, so it has no effect and is removed when the GUI saves the configuration.";

            var repaired = firstRuleWithId.HasValue ? "rule " + (firstRuleWithId.Value + 1) : "the rule";
            return " dns.proxyId names it, so it is kept, but DNS Proxy mode cannot use it as it is; switching DNS " +
                   "to Proxy mode in the GUI assigns " + repaired + " a new id, or fix the id and dns.proxyId.";
        }

        private static void ValidateDns(DnsSettings dns, IList<ProxyRule> rules, ICollection<ValidationIssue> issues)
        {
            if (dns == null)
                return; // Omitted means Direct.

            DnsRoutingMode mode;
            if (!DnsConfiguration.TryGetMode(dns.Mode, out mode))
            {
                issues.Add(Error(
                    "DNS_MODE_UNKNOWN",
                    "The DNS mode must be Direct or Proxy.",
                    "dns.mode"));
                return;
            }

            if (mode == DnsRoutingMode.Direct)
            {
                if (!string.IsNullOrWhiteSpace(dns.ServerOverride))
                {
                    issues.Add(Warning(
                        "DNS_SERVER_OVERRIDE_IGNORED",
                        "The DNS server override is used only in Proxy mode; in Direct mode DNS keeps its original destination.",
                        "dns.serverOverride"));
                }
                return;
            }

            if (string.IsNullOrWhiteSpace(dns.ProxyId))
            {
                issues.Add(Error(
                    "DNS_PROXY_ID_MISSING",
                    "DNS Proxy mode requires dns.proxyId to name the id of the proxy rule that carries DNS.",
                    "dns.proxyId"));
                return;
            }

            var ruleIndex = DnsConfiguration.FindProxyRuleIndex(rules, dns.ProxyId);
            if (ruleIndex < 0)
            {
                issues.Add(Error(
                    "DNS_PROXY_NOT_FOUND",
                    "No proxy rule has the id '" + dns.ProxyId.Trim() + "'. Set dns.proxyId to the id of an existing proxy rule; " +
                    "DNS is never switched to another proxy automatically.",
                    "dns.proxyId"));
                return;
            }

            var rule = rules[ruleIndex];
            if (!rule.Enabled)
            {
                issues.Add(Error(
                    "DNS_PROXY_DISABLED",
                    "The DNS proxy (rule " + (ruleIndex + 1) + ") is disabled. Enable that rule or select another proxy; " +
                    "DNS is never switched to another proxy automatically.",
                    "dns.proxyId",
                    ruleIndex));
                // Keep checking the rest of the DNS settings, so that re-enabling the rule does
                // not reveal further errors that were present all along.
            }

            ProxyProtocolSelection protocols;
            try
            {
                protocols = ConfigurationValueParser.GetProtocols(rule.SupportedProtocols);
            }
            catch (InvalidOperationException)
            {
                return; // PROTOCOL_UNKNOWN is already reported for the rule.
            }

            if (protocols != ProxyProtocolSelection.Both)
            {
                issues.Add(Error(
                    "DNS_PROXY_PROTOCOLS_UNSUPPORTED",
                    "The DNS proxy (rule " + (ruleIndex + 1) + ") must support both TCP and UDP: DNS uses UDP and falls back to TCP " +
                    "for truncated answers. Enable both protocols on that rule or select another proxy.",
                    "dns.proxyId"));
            }

            ProxyAddressFamilySelection families;
            try
            {
                families = ConfigurationValueParser.GetAddressFamilies(rule.SupportedAddressFamilies);
            }
            catch (InvalidOperationException)
            {
                return; // ADDRESS_FAMILIES_EMPTY or ADDRESS_FAMILY_UNKNOWN is already reported.
            }

            DnsServerOverride serverOverride = null;
            if (!string.IsNullOrWhiteSpace(dns.ServerOverride))
            {
                DnsServerOverrideParseError error;
                if (!DnsConfiguration.TryParseServerOverride(dns.ServerOverride, out serverOverride, out error))
                {
                    issues.Add(Error(
                        error == DnsServerOverrideParseError.InvalidPort ? "DNS_SERVER_OVERRIDE_PORT_INVALID" : "DNS_SERVER_OVERRIDE_INVALID",
                        error == DnsServerOverrideParseError.InvalidPort
                            ? "The DNS server override port must be an integer from 1 to 65535."
                            : error == DnsServerOverrideParseError.UnusableAddress
                                ? "The DNS server override must be a unicast address (not unspecified, broadcast, multicast, or IPv4-mapped)."
                                : "The DNS server override must be an IPv4 or IPv6 address literal such as 1.1.1.1 or " +
                                  "[2606:4700:4700::1111]:53. Host names are not accepted because resolving them would itself require DNS.",
                        "dns.serverOverride"));
                    return;
                }

                var overrideFamily = serverOverride.IsIpv6 ? ProxyAddressFamilySelection.Ipv6 : ProxyAddressFamilySelection.Ipv4;
                if ((families & overrideFamily) == 0)
                {
                    issues.Add(Error(
                        "DNS_SERVER_OVERRIDE_FAMILY_UNSUPPORTED",
                        "The DNS server override is " + (serverOverride.IsIpv6 ? "IPv6" : "IPv4") + " but the DNS proxy (rule " +
                        (ruleIndex + 1) + ") does not accept " + (serverOverride.IsIpv6 ? "IPv6" : "IPv4") + " destinations.",
                        "dns.serverOverride"));
                    return;
                }

                issues.Add(Warning(
                    "DNS_SERVER_OVERRIDE_OTHER_FAMILY_BLOCKED",
                    "DNS queries addressed to " + (serverOverride.IsIpv6 ? "IPv4" : "IPv6") + " servers are blocked because the " +
                    "server override is " + (serverOverride.IsIpv6 ? "IPv6" : "IPv4") + ". Name resolution then relies on Windows " +
                    "querying a DNS server of the override's address family.",
                    "dns.serverOverride"));
            }
            else if (families != ProxyAddressFamilySelection.Both)
            {
                var unsupported = (families & ProxyAddressFamilySelection.Ipv6) == 0 ? "IPv6" : "IPv4";
                issues.Add(Warning(
                    "DNS_PROXY_FAMILY_BLOCKED",
                    "The DNS proxy (rule " + (ruleIndex + 1) + ") does not accept " + unsupported + " destinations, so DNS queries " +
                    "addressed to " + unsupported + " servers are blocked rather than sent directly.",
                    "dns.proxyId"));
            }
        }

        /// <summary>
        /// Shortens text quoted from the configuration, such as an ignored value that may be a
        /// large object, so a message stays readable in the GUI and the service log.
        /// </summary>
        private static string Abbreviate(string text, int maximumLength)
        {
            if (text.Length <= maximumLength)
                return text;
            var length = maximumLength - 1;
            // Never split a surrogate pair, which would leave half a character in the message.
            if (char.IsHighSurrogate(text[length - 1]))
                length--;
            return text.Substring(0, length) + "\u2026";
        }

        private static bool IsEnabled(ProxyRule rule)
        {
            return rule != null && rule.Enabled;
        }

        private static string RulePath(int index)
        {
            return "proxies[" + index + "]";
        }

        private static ValidationIssue Error(string code, string message, string path, int? ruleIndex = null)
        {
            return new ValidationIssue(ValidationSeverity.Error, code, message, path, ruleIndex);
        }

        private static ValidationIssue Warning(string code, string message, string path, int? ruleIndex = null)
        {
            return new ValidationIssue(ValidationSeverity.Warning, code, message, path, ruleIndex);
        }

        private static ValidationIssue Info(string code, string message, string path, int? ruleIndex = null)
        {
            return new ValidationIssue(ValidationSeverity.Info, code, message, path, ruleIndex);
        }

        private sealed class ApplicationMatch
        {
            public ApplicationMatch(int ruleIndex, string value)
            {
                RuleIndex = ruleIndex;
                Value = value;
            }

            public int RuleIndex { get; }

            public string Value { get; }
        }
    }
}
