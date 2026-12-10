using NUnit.Framework;
using ProxiFyre.Configuration;
using System;
using System.Collections.Generic;
using System.Linq;

namespace ProxiFyre.Tests
{
    [TestFixture]
    public sealed class ConfigurationValidatorTests
    {
        private readonly ConfigurationValidator _validator = new ConfigurationValidator();

        [Test]
        public void MissingAndEmptyProxyListsHaveDistinctErrors()
        {
            var missing = TestModels.ValidConfiguration();
            missing.Proxies = null;
            var empty = TestModels.ValidConfiguration();
            empty.Proxies.Clear();

            HasIssue(_validator.Validate(missing), "PROXIES_MISSING", ValidationSeverity.Error);
            HasIssue(_validator.Validate(empty), "PROXIES_EMPTY", ValidationSeverity.Error);
        }

        [Test]
        public void NullProxyEntryIsAnError()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0] = null;

            HasIssue(_validator.Validate(configuration), "PROXY_NULL", ValidationSeverity.Error);
        }

        [TestCase(null, "ENDPOINT_MISSING")]
        [TestCase("", "ENDPOINT_MISSING")]
        [TestCase("proxy.example.com", "ENDPOINT_PORT_INVALID")]
        [TestCase("proxy.example.com:0", "ENDPOINT_PORT_INVALID")]
        [TestCase("proxy.example.com:65536", "ENDPOINT_PORT_INVALID")]
        [TestCase("[2001:db8::1]:1080", "ENDPOINT_IPV6_UNSUPPORTED")]
        [TestCase("2001:db8::1:1080", "ENDPOINT_IPV6_UNSUPPORTED")]
        public void InvalidEndpointsAreRejectedWithoutDnsLookup(string endpoint, string expectedCode)
        {
            var rule = TestModels.ValidRule();
            rule.Socks5ProxyEndpoint = endpoint;

            HasIssue(_validator.ValidateRule(rule), expectedCode, ValidationSeverity.Error);
        }

        [TestCase("127.0.0.1:1")]
        [TestCase("proxy.example.com:65535")]
        [TestCase("localhost:1080")]
        public void HostnamesAndIpv4EndpointsAreAccepted(string endpoint)
        {
            var rule = TestModels.ValidRule();
            rule.Socks5ProxyEndpoint = endpoint;

            NoIssueWithPrefix(_validator.ValidateRule(rule), "ENDPOINT_");
        }

        [Test]
        public void AuthenticationRequiresBothFieldsAndNeverIncludesPasswordInDiagnostics()
        {
            var rule = TestModels.ValidRule();
            rule.Username = "user";
            rule.Password = null;
            HasIssue(_validator.ValidateRule(rule), "AUTH_PASSWORD_MISSING", ValidationSeverity.Error);

            rule.Username = null;
            rule.Password = "top-secret-value";
            var result = _validator.ValidateRule(rule);
            HasIssue(result, "AUTH_USERNAME_MISSING", ValidationSeverity.Error);
            Assert.That(result.Issues.All(issue => !issue.Message.Contains("top-secret-value")), Is.True);
        }

        [Test]
        public void AuthenticationCredentialsRespectNativeEncodedByteLimit()
        {
            var rule = TestModels.ValidRule();
            rule.Username = new string('u', ConfigurationValidator.Socks5CredentialMaximumEncodedBytes);
            rule.Password = new string('p', ConfigurationValidator.Socks5CredentialMaximumEncodedBytes);

            var boundary = _validator.ValidateRule(rule, 2);

            NoIssueWithPrefix(boundary, "AUTH_USERNAME_TOO_LONG");
            NoIssueWithPrefix(boundary, "AUTH_PASSWORD_TOO_LONG");

            rule.Username += "u";
            var usernameTooLong = _validator.ValidateRule(rule, 2);
            HasIssue(usernameTooLong, "AUTH_USERNAME_TOO_LONG", ValidationSeverity.Error);
            Assert.That(
                usernameTooLong.Issues.Single(issue => issue.Code == "AUTH_USERNAME_TOO_LONG").Path,
                Is.EqualTo("proxies[2].username"));

            rule.Username = "user";
            rule.Password += "p";
            var passwordTooLong = _validator.ValidateRule(rule, 2);
            HasIssue(passwordTooLong, "AUTH_PASSWORD_TOO_LONG", ValidationSeverity.Error);
            Assert.That(
                passwordTooLong.Issues.Single(issue => issue.Code == "AUTH_PASSWORD_TOO_LONG").Path,
                Is.EqualTo("proxies[2].password"));
            Assert.That(
                passwordTooLong.Issues.All(issue => !issue.Message.Contains(rule.Password)),
                Is.True,
                "Credential validation must not echo secret values.");
        }

        [Test]
        public void WhitespaceApplicationIsIgnoredButExplicitEmptyStringIsCatchAll()
        {
            var whitespace = TestModels.ValidRule();
            whitespace.AppNames = new List<string> { "   " };
            var whitespaceResult = _validator.ValidateRule(whitespace);
            HasIssue(whitespaceResult, "APP_NAME_WHITESPACE", ValidationSeverity.Warning);
            HasIssue(whitespaceResult, "APP_NAMES_EMPTY", ValidationSeverity.Warning);

            var catchAll = TestModels.ValidConfiguration();
            catchAll.Proxies[0].AppNames = new List<string> { string.Empty };
            var catchAllResult = _validator.Validate(catchAll);
            Assert.That(catchAllResult.IsValid, Is.True);
            NoIssueWithPrefix(catchAllResult, "APP_NAME_WHITESPACE");
            NoIssueWithPrefix(catchAllResult, "CATCH_ALL_NOT_LAST");
        }

        [Test]
        public void CatchAllBeforeAnotherRuleWarnsAboutShadowing()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { string.Empty };
            configuration.Proxies.Add(TestModels.ValidRule());

            HasIssue(_validator.Validate(configuration), "CATCH_ALL_NOT_LAST", ValidationSeverity.Warning);
        }

        [Test]
        public void MultipleCatchAllRulesWarn()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { string.Empty };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { string.Empty };
            configuration.Proxies.Add(second);

            HasIssue(_validator.Validate(configuration), "MULTIPLE_CATCH_ALL_RULES", ValidationSeverity.Warning);
        }

        [Test]
        public void DuplicateAndOverlappingApplicationMatchesWarnWithoutReordering()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "firefox", "FIREFOX" };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { "firefox.exe" };
            configuration.Proxies.Add(second);

            var result = _validator.Validate(configuration);

            HasIssue(result, "APP_MATCH_DUPLICATE", ValidationSeverity.Warning);
            HasIssue(result, "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
            Assert.That(result.Issues.Any(issue => issue.Code == "APP_MATCH_SHADOWED" &&
                                                   issue.ProxyRuleIndex == 0), Is.False,
                "A duplicate inside one rule must not be described as shadowed by an earlier rule.");
            Assert.That(result.Issues.Any(issue => issue.Code == "APP_MATCH_SHADOWED" &&
                                                   issue.ProxyRuleIndex == 1), Is.True);
            Assert.That(configuration.Proxies[0].AppNames[0], Is.EqualTo("firefox"));
            Assert.That(configuration.Proxies[1].AppNames[0], Is.EqualTo("firefox.exe"));
        }

        [TestCase(@"C:\Apps\firefox.exe", "firefox.exe")]
        [TestCase("firefox", @"C:\Apps\firefox.exe")]
        [TestCase(@"C:\Apps\firefox", "firefox.exe")]
        [TestCase(@"\", "chrome")]
        [TestCase(@":\", "chrome")]
        [TestCase(@"C:\", "chrome")]
        [TestCase(@"c:/", "chrome.exe")]
        public void FullPathAndExecutableNameOverlapsAreReported(string earlier, string later)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { later };
            configuration.Proxies.Add(second);

            HasIssue(_validator.Validate(configuration), "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [TestCase(@"C:\Games\**", @"C:\Games\Foo\foo.exe")]
        [TestCase(@"C:\Games\**", @"C:\Games\Sub\*.exe")]
        [TestCase(@"C:\Games\Sub\*.exe", @"C:\Games\**")]
        [TestCase(@"**\chrome.exe", "chrome")]
        [TestCase("chrome", @"**\chrome*.exe")]
        [TestCase(@"C:\Games\**", @"C:\Games\")]
        [TestCase(@"C:\Games\Sub\**", @"C:\Games\")]
        [TestCase(@"C:\Program Files\Foo\**", @"C:\Prog")]
        [TestCase(@"C:/Apps/firefox.exe", @"C:\Apps\firefox.exe")]
        [TestCase(@"C:\Apps\*\app.exe", @"\Apps\")]
        [TestCase(@"C:\Games\**\*.exe", @"\bin\x")]
        [TestCase(@"C:\Games\**", @"Games\Sub\")]
        [TestCase(@"C:\Users\john.doe", @"C:\Users\*\AppData\**")]
        [TestCase(@"C:\Users\*\AppData\**", @"C:\Users\john.doe")]
        [TestCase(@"C:\Games\*.exe", @"C:\Games\x.exe")]
        [TestCase(@"C:\Games\**", @"\\?\C:\Games\sub")]
        [TestCase(@"\\server\share\**", @"\\?\UNC\server\share\")]
        [TestCase(@"\\?\C:\Games\", @"C:\Games\x.exe")]
        [TestCase(@"C:\Games\**", @"C:\Games\*.exe")]
        [TestCase(@"C:\Games\*\**", @"C:\Games\*\x.exe")]
        [TestCase(@"C:\Games\**", @"C:\Games\*\**")]
        [TestCase(@"C:\Tools\app.exec*", @"C:\Tools\app.exe")]
        [TestCase(@"C:\Tools\app.exe*\**", @"C:\Tools\app.exe")]
        [TestCase(@"C:\Tools\*\**\*.exe", @"C:\Tools\app.exe")]
        [TestCase(@"**\chrome.exe", "chrome")]
        [TestCase(@"**\chrome.beta.exe", "chrome")]
        [TestCase(@"**\chrome.co?", "chrome")]
        [TestCase(@"**\chrome.*", "chrome")]
        [TestCase(@"**\chrome.exe", @"C:\Games\chrome.exe")]
        [TestCase(@"C:\Games\chrome.exe", @"**\chrome.exe")]
        [TestCase(@"C:\**", "chrome")]
        [TestCase(@"C:\*\**", "chrome.exe")]
        [TestCase(@"C:\**\*", "chrome")]
        [TestCase(@"?:\*\**", "chrome")]
        public void PathPatternOverlapsAreReported(string earlier, string later)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { later };
            configuration.Proxies.Add(second);

            HasIssue(_validator.Validate(configuration), "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [TestCase(@"C:\Games\**", "chrome")]
        [TestCase(@"C:\Games\*", "chrome.exe")]
        [TestCase(@"C:\Games\**", @"D:\Games\**")]
        [TestCase(@"C:\Games\**", @"C:\GamesOld\**")]
        [TestCase(@"C:\Games\**", @"D:\Tools\tool.exe")]
        [TestCase(@"**\a.exe", @"**\b.exe")]
        [TestCase(@"C:\Games\*.exe", @"C:\Games\*.dll")]
        [TestCase(@"C:\GamesOld\**", @"C:\Games\")]
        [TestCase(@"C:\Games\Sub\*.exe", @"C:\Games\Other\")]
        [TestCase(@"**\chrome.exe", "firefox")]
        [TestCase(@"C:\Games\*.exe", @"C:\Games\sub\x.exe")]
        [TestCase(@"C:\Games\*\bin\x.exe", @"C:\Games\foo\lib\x.exe")]
        [TestCase(@"C:\A\B\**", @"C:\A\*.exe")]
        [TestCase(@"C:\Games\*.dll", @"C:\Games\x.exe")]
        [TestCase(@"C:\Users\*\AppData\**", @"C:\Users\john.doe\Desktop")]
        [TestCase(@"\\?\UNC\server\share\", @"\\server\share\x.exe")]
        [TestCase(@"C:\Games\*.exe", @"\Steam\")]
        [TestCase(@"Games\", @"D:\Other\*.exe")]
        [TestCase(@"C:\Games\*\**", @"C:\Games\*.exe")]
        [TestCase(@"C:\Games\*.exe", @"C:\Games\*\**")]
        [TestCase(@"C:\Games\**", @"C:\Game?")]
        [TestCase(@"C:\Game?", @"C:\Games\**")]
        [TestCase(@"**\chrome", "chrome.exe")]
        [TestCase(@"C:\Apps\chrom?", "chrome.exe")]
        [TestCase(@"**\chromex.co?", "chrome")]
        [TestCase(@"**\chrome.co?", "chrome.exe")]
        [TestCase(@"**\chrome.exe", @"C:\Games\**")]
        [TestCase(@"C:\Games\**", @"**\chrome.exe")]
        [TestCase(@"**\chrome*.exe", @"C:\Games\**")]
        [TestCase(@"C:\Games\**", @"**\chrome*.exe")]
        [TestCase(@"**\app1.exe", @"D:\Tools\12\*.exe")]
        [TestCase(@"**\app1.exe", @"C:\Program Files\Vendor11\")]
        [TestCase(@"\Steam\", @"**\steam.exe")]
        public void DisjointPathPatternsAreNotReported(string earlier, string later)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { later };
            configuration.Proxies.Add(second);

            NoIssueWithPrefix(_validator.Validate(configuration), "APP_MATCH_SHADOWED");

            // The same configuration with includeChildren on the later rule: a folder or pattern
            // that may contain the application is reported separately, because if the application
            // is installed there the earlier rule routes it and its children do not inherit.
            second.IncludeChildren = true;
            var mayBeShadowed = _validator.Validate(configuration).Issues
                .Any(issue => issue.Code == "INCLUDE_CHILDREN_MAY_BE_SHADOWED");
            Assert.That(mayBeShadowed, Is.EqualTo(FolderMayContainName(earlier, later)),
                "INCLUDE_CHILDREN_MAY_BE_SHADOWED for " + earlier + " then " + later);
        }

        /// <summary>
        /// Expected INCLUDE_CHILDREN_MAY_BE_SHADOWED for the disjoint cases above: the earlier entry
        /// is a folder or a pattern ending in "**" that may contain the later file-name entry, or
        /// its file-name part can be that application. The other cases are two path entries, or an
        /// earlier entry whose file-name part names another program.
        /// </summary>
        private static bool FolderMayContainName(string earlier, string later)
        {
            var folderCases = new[]
            {
                (@"C:\Games\**", "chrome"),
                (@"C:\Games\*", "chrome.exe"),
                // A later file-name-only pattern is compared by its file name, as a name entry.
                (@"C:\Games\**", @"**\chrome.exe"),
                (@"C:\Games\**", @"**\chrome*.exe"),
                (@"\Steam\", @"**\steam.exe"),
            };
            return folderCases.Any(pair =>
                string.Equals(pair.Item1, earlier, StringComparison.Ordinal) &&
                string.Equals(pair.Item2, later, StringComparison.Ordinal));
        }

        [TestCase(@"**\chrome", @"**\chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe")]
        [TestCase(@"C:\Games\**\game", @"C:\Games\**\game.exe", @"C:\Games\Studio\game.exe")]
        [TestCase(@"C:/Games/*/bin", @"C:\Games\*\bin.exe", @"C:\Games\x\bin.exe")]
        public void APatternWhoseFileNameHasNoExtensionIsReported(string value, string suggestion, string program)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { value };
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            var appIssue = result.Issues.Single(issue => issue.Code == "APP_PATTERN_NO_EXTENSION");
            Assert.That(appIssue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            StringAssert.Contains("Use " + suggestion + " ", appIssue.Message);
            HasIssue(result, "EXCLUSION_PATTERN_NO_EXTENSION", ValidationSeverity.Warning);
            Assert.That(ApplicationMatchPattern.IsMatch(value, program), Is.False);
            Assert.That(ApplicationMatchPattern.IsMatch(suggestion, program), Is.True);
        }

        [TestCase(@"**\chrome.exe")]
        [TestCase(@"**\chrom*")]
        [TestCase(@"C:\Games\**")]
        [TestCase(@"C:\Games\*")]
        [TestCase(@"**\setup.ex?")]
        public void PatternsWithAnExtensionOrWildcardFileNameAreNotReportedAsMissingOne(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { value };
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            Assert.That(result.Issues.Any(issue => issue.Code.EndsWith("_PATTERN_NO_EXTENSION")), Is.False);
        }

        [TestCase("Games/*.exe")]
        [TestCase("C://Games/*.exe")]
        public void ASlashEntryThatNeverMatchesGetsNoNormalizedInfo(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            NoIssueWithPrefix(result, "EXCLUSION_SLASH_NORMALIZED");
            Assert.That(result.Issues.Any(issue => issue.Severity == ValidationSeverity.Warning &&
                                                   issue.Code.StartsWith("EXCLUSION_PATTERN_")), Is.True);
        }

        [TestCase(@"?\UNC\", true)]
        [TestCase(@"\\?", true)]
        [TestCase(@"Games\chrom?.exe", false)]
        public void ANotAnchoredEntryWithPartOfALongPathPrefixExplainsTheChange(string value, bool hinted)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            var issue = _validator.Validate(configuration).Issues.Single(found => found.Code == "EXCLUSION_PATTERN_NOT_ANCHORED");
            Assert.That(issue.Message.Contains("Before 2.9.0"), Is.EqualTo(hinted), issue.Message);
        }

        [TestCase(@"C:\Program Files\..\Tools\*.exe")]
        [TestCase(@"C:\.\Tools\*.exe")]
        [TestCase(@"**\..\*.exe")]
        [TestCase(@"C:/Games/../*.exe")]
        public void APatternWithADotFolderNeverMatchesAndDoesNotShadow(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { value };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { @"C:\Tools\x.exe" };
            configuration.Proxies.Add(second);
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            HasIssue(result, "APP_PATTERN_DOT_SEGMENT", ValidationSeverity.Warning);
            HasIssue(result, "EXCLUSION_PATTERN_DOT_SEGMENT", ValidationSeverity.Warning);
            NoIssueWithPrefix(result, "APP_MATCH_SHADOWED");
            NoIssueWithPrefix(result, "EXCLUSION_SLASH_NORMALIZED");
        }

        [TestCase(@"C:\Games\.config\*.exe")]
        [TestCase(@"C:\Games\..x\*.exe")]
        [TestCase(@"C:\Games\*\*.exe")]
        public void DotsInsideFolderNamesAreNotDotSegments(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };

            NoIssueWithPrefix(_validator.Validate(configuration), "EXCLUSION_PATTERN_DOT_SEGMENT");
        }

        [Test]
        public void AGlobstarOnlyPatternIsNotADuplicateOfTheBareName()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "**", @"**\**" };
            var result = _validator.ValidateRule(rule);

            NoIssueWithPrefix(result, "APP_MATCH_DUPLICATE");
            HasIssue(result, "APP_NAME_WILDCARD_UNSUPPORTED", ValidationSeverity.Warning);
        }

        [Test]
        public void EntriesDifferingOnlyInSlashDirectionAreDuplicates()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { @"C:\Games\**", "c:/games/**" };

            HasIssue(_validator.ValidateRule(rule), "APP_MATCH_DUPLICATE", ValidationSeverity.Warning);
        }

        [TestCase("chrome*")]
        [TestCase("*")]
        [TestCase("app?.exe")]
        public void NameWildcardsAreReportedAsNeverMatching(string value)
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { value };
            var result = _validator.ValidateRule(rule);

            HasIssue(result, "APP_NAME_WILDCARD_UNSUPPORTED", ValidationSeverity.Warning);
            Assert.That(result.IsValid, Is.True, "a warning, so older configurations still start");

            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            HasIssue(_validator.Validate(configuration), "EXCLUSION_NAME_WILDCARD_UNSUPPORTED", ValidationSeverity.Warning);
        }

        [TestCase("chrom?", @"**\chrom?.exe", @"**\*chrom?*")]
        [TestCase("chrome*", @"**\chrome*", @"**\*chrome*")]
        [TestCase("*proxy", @"**\*proxy.exe", @"**\*proxy*")]
        [TestCase("app?.exe", @"**\app?.exe", @"**\*app?.exe*")]
        public void NameWildcardAdviceSuggestsAPatternThatMatchesTheFileName(string value, string appAdvice, string exclusionAdvice)
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { value };
            var appIssue = _validator.ValidateRule(rule).Issues.Single(issue => issue.Code == "APP_NAME_WILDCARD_UNSUPPORTED");
            StringAssert.Contains("Use " + appAdvice + " ", appIssue.Message);
            Assert.That(ApplicationMatchPattern.IsMatch(appAdvice, @"C:\Apps\" + SampleFileFor(value)), Is.True);

            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            var exclusionIssue = _validator.Validate(configuration).Issues.Single(issue => issue.Code == "EXCLUSION_NAME_WILDCARD_UNSUPPORTED");
            StringAssert.Contains("Use " + exclusionAdvice + " ", exclusionIssue.Message);
        }

        [TestCase("*.exe", false)]
        [TestCase("*.EXE", false)]
        [TestCase("?", true)] // "**\?.exe": one-letter names
        [TestCase("*e", true)]
        [TestCase("x*", true)]
        [TestCase("*.ex?", false)]
        public void NameWildcardAdviceNeverSuggestsABroadPattern(string value, bool expectsSuggestion)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { value };
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            foreach (var issue in result.Issues.Where(issue => issue.Code.EndsWith("_NAME_WILDCARD_UNSUPPORTED")))
            {
                var start = issue.Message.IndexOf("Use **", System.StringComparison.Ordinal);
                if (start < 0)
                    continue;
                var suggestion = issue.Message.Substring(start + 4).Split(' ')[0];
                var check = TestModels.ValidConfiguration();
                check.Excludes = new List<string> { suggestion };
                var checkResult = _validator.Validate(check);
                Assert.That(checkResult.Issues.Any(found => found.Code == "EXCLUSION_PATTERN_BROAD"), Is.False,
                    issue.Code + " suggests " + suggestion);
            }

            var exclusionIssue = result.Issues.Single(issue => issue.Code == "EXCLUSION_NAME_WILDCARD_UNSUPPORTED");
            Assert.That(exclusionIssue.Message.Contains("Use **"), Is.EqualTo(expectsSuggestion), exclusionIssue.Message);
        }

        [Test]
        public void AnExclusionWhoseSubstringFormIsBroadSuggestsTheWholeNameForm()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { "x*" };
            var issue = _validator.Validate(configuration).Issues.Single(found => found.Code == "EXCLUSION_NAME_WILDCARD_UNSUPPORTED");
            StringAssert.Contains(@"Use **\x* ", issue.Message);
        }

        [Test]
        public void ABroadApplicationNameWildcardAsksForNamesOrAnEmptyString()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "*.exe" };
            var issue = _validator.ValidateRule(rule).Issues.Single(found => found.Code == "APP_NAME_WILDCARD_UNSUPPORTED");
            StringAssert.DoesNotContain("Use **", issue.Message);
            StringAssert.Contains("Name the applications", issue.Message);
            StringAssert.Contains("empty string", issue.Message);
        }

        [TestCase("*")]
        [TestCase("**")]
        public void WildcardOnlyNamesGetNoPatternThatMatchesEverything(string value)
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { value };
            var appIssue = _validator.ValidateRule(rule).Issues.Single(issue => issue.Code == "APP_NAME_WILDCARD_UNSUPPORTED");
            StringAssert.DoesNotContain("**\\", appIssue.Message);
            StringAssert.Contains("empty string", appIssue.Message);

            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            var exclusionIssue = _validator.Validate(configuration).Issues.Single(issue => issue.Code == "EXCLUSION_NAME_WILDCARD_UNSUPPORTED");
            StringAssert.DoesNotContain("**\\", exclusionIssue.Message);
            StringAssert.DoesNotContain("Use ", exclusionIssue.Message);
        }

        private static string SampleFileFor(string value)
        {
            switch (value)
            {
                case "chrom?": return "chrome.exe";
                case "chrome*": return "chrome.exe";
                case "*proxy": return "chrome_proxy.exe";
                default: return "app1.exe";
            }
        }

        [TestCase(@"Games\**")]
        [TestCase(@"\Games\*.exe")]
        [TestCase("Games/*.exe")]
        [TestCase(@"\\?\C:\Games\**")]
        public void UnanchoredPathPatternsAreReportedAsNeverMatching(string value)
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { value };
            HasIssue(_validator.ValidateRule(rule), "APP_PATTERN_NOT_ANCHORED", ValidationSeverity.Warning);

            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            HasIssue(_validator.Validate(configuration), "EXCLUSION_PATTERN_NOT_ANCHORED", ValidationSeverity.Warning);
        }

        [TestCase(@"C:\Games\**")]
        [TestCase("C:/Games/**")]
        [TestCase(@"**\Discord.exe")]
        [TestCase(@"\\server\share\**")]
        [TestCase(@"C:\Users\*\AppData\Local\Discord\app-*\Discord.exe")]
        [TestCase(@"C:\Games\")]
        [TestCase("C:/Games/")]
        [TestCase(@"\**\chrome.exe")]
        public void AnchoredPatternsAndPlainPathsAreAccepted(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { value };
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            foreach (var issue in result.Issues)
            {
                if (issue.Code == "APP_MATCH_SLASH_NORMALIZED" || issue.Code == "EXCLUSION_SLASH_NORMALIZED")
                    continue;
                if (issue.Code.StartsWith("APP_") || issue.Code.StartsWith("EXCLUSION_"))
                    Assert.Fail("Unexpected issue: " + issue.Code + " for " + value);
            }

            if (value.IndexOf('/') >= 0)
            {
                HasIssue(result, "APP_MATCH_SLASH_NORMALIZED", ValidationSeverity.Warning);
                HasIssue(result, "EXCLUSION_SLASH_NORMALIZED", ValidationSeverity.Warning);
            }
        }


        [TestCase(@"C:\\Games\**")]
        [TestCase(@"C:\Games\**\")]
        [TestCase(@"C:\Games\*\")]
        [TestCase("c:/games/**/")]
        [TestCase(@"**\")]
        [TestCase(@"?\")]
        public void EmptySegmentsInPathPatternsAreReportedAsNeverMatching(string value)
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { value };
            HasIssue(_validator.ValidateRule(rule), "APP_PATTERN_EMPTY_SEGMENT", ValidationSeverity.Warning);

            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            HasIssue(_validator.Validate(configuration), "EXCLUSION_PATTERN_EMPTY_SEGMENT", ValidationSeverity.Warning);
        }

        [Test]
        public void SurroundingWhitespaceOnAPatternIsReportedAndDoesNotShadow()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { @"C:\Games\** " };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { @"C:\Games\x.exe" };
            configuration.Proxies.Add(second);

            var result = _validator.Validate(configuration);
            HasIssue(result, "APP_PATTERN_SURROUNDING_WHITESPACE", ValidationSeverity.Warning);
            NoIssueWithPrefix(result, "APP_MATCH_SHADOWED");
        }

        [Test]
        public void SurroundingWhitespaceOnAPlainPathIsMatchedAsWrittenAndStillShadows()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { @" (x86)\Steam\" };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { @"C:\Program Files (x86)\Steam\steam.exe" };
            configuration.Proxies.Add(second);
            configuration.Excludes = new List<string> { " helper" };

            var result = _validator.Validate(configuration);
            NoIssueWithPrefix(result, "APP_PATTERN_SURROUNDING_WHITESPACE");
            NoIssueWithPrefix(result, "EXCLUSION_PATTERN_SURROUNDING_WHITESPACE");
            NoIssueWithPrefix(result, "APP_PATH_LEADING_WHITESPACE");
            NoIssueWithPrefix(result, "EXCLUSION_PATH_LEADING_WHITESPACE");
            HasIssue(result, "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [Test]
        public void TrailingWhitespaceOnAnApplicationNameIsReported()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "chrome " };

            var result = _validator.ValidateRule(rule);
            var issue = result.Issues.Single(item => item.Code == "APP_NAME_TRAILING_WHITESPACE");
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            StringAssert.Contains("\"chrome \"", issue.Message);
            StringAssert.Contains("\"chrome .exe\"", issue.Message);
            NoIssueWithPrefix(result, "APP_PATTERN_");
        }

        [Test]
        public void TrailingWhitespaceMessageUsesTheEntryAsTheExample()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "chrome.exe " };

            var result = _validator.ValidateRule(rule);
            var issue = result.Issues.Single(item => item.Code == "APP_NAME_TRAILING_WHITESPACE");
            StringAssert.Contains("\"chrome.exe \"", issue.Message);
            StringAssert.Contains("\"chrome.exe .exe\"", issue.Message);
            StringAssert.DoesNotContain("\"chrome .exe\"", issue.Message);
        }

        [Test]
        public void AWildcardNameWithTrailingWhitespaceIsOnlyReportedAsUnsupported()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "chrome* " };

            var result = _validator.ValidateRule(rule);
            HasIssue(result, "APP_NAME_WILDCARD_UNSUPPORTED", ValidationSeverity.Warning);
            NoIssueWithPrefix(result, "APP_NAME_TRAILING_WHITESPACE");
        }

        [TestCase(@"**\chrome*.exe", @"**\chrome_proxy.exe")]
        [TestCase(@"**\chrome_proxy.exe", @"**\chrome*.exe")]
        [TestCase(@"**\chrom?.exe", @"**\chrome.exe")]
        [TestCase(@"**\chrome.exe", @"**\chrom?.exe")]
        [TestCase(@"**\chrome*.exe", @"C:\Tools\chrome_proxy.exe")]
        [TestCase(@"C:\Tools\chrome_proxy.exe", @"**\chrome*.exe")]
        [TestCase(@"C:\**", @"**\chrome*.exe")]
        [TestCase(@"**\chrome*.exe", @"C:\**")]
        public void FileNameOnlyWildcardPatternsShadowCompatibleEntries(string earlier, string later)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { later };
            configuration.Proxies.Add(second);

            HasIssue(_validator.Validate(configuration), "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [TestCase(@"C:\", @"**\chrome.exe")]
        [TestCase(@"**\chrome.exe", @"C:\")]
        [TestCase(@"C:\", @"**\chrome*.exe")]
        [TestCase(@"**\chrome*.exe", @"C:\")]
        public void DriveRootPlainPathsShadowFileNameOnlyPatterns(string earlier, string later)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { later };
            configuration.Proxies.Add(second);

            HasIssue(_validator.Validate(configuration), "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [TestCase(@"C:\Apps\chrome", @"**\chrome*.exe")]
        [TestCase(@"**\chrome*.exe", @"C:\Apps\chrome")]
        [TestCase(@"C:\Apps\chrome", @"**\chrome.exe")]
        [TestCase(@"**\chrome.exe", @"C:\Apps\chrome")]
        [TestCase(@"C:\Apps\Chrome", @"**\chrome*.exe")]
        [TestCase(@"**\chrome*.EXE", @"c:\apps\CHROME")]
        [TestCase(@"C:\Apps\chrome", @"**\chrom?.exe")]
        [TestCase(@"**\chrom?.exe", @"C:\Apps\chrome")]
        [TestCase(@"C:\Apps\chro", @"**\chrome*.exe")]
        [TestCase(@"**\chrome*.exe", @"C:\Apps\chro")]
        [TestCase(@"C:\Apps\chro", @"**\chrome.exe")]
        [TestCase(@"**\chrome.exe", @"C:\Apps\chro")]
        public void PlainPathFileNameStemsShadowCompatibleFileNamePatterns(string earlier, string later)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { later };
            configuration.Proxies.Add(second);

            HasIssue(_validator.Validate(configuration), "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [TestCase(@"C:\Apps\firefox", @"**\chrome*.exe")]
        [TestCase(@"**\chrome*.exe", @"C:\Apps\firefox")]
        [TestCase(@"C:\Apps\", @"**\chrome*.exe")]
        [TestCase(@"**\chrome*.exe", @"C:\Apps\")]
        [TestCase(@"C:\Apps\chrome", @"**\ch???.exe")]
        [TestCase(@"**\ch???.exe", @"C:\Apps\chrome")]
        [TestCase(@"C:\Apps\firefox", @"**\chrome.exe")]
        [TestCase(@"**\chrome.exe", @"C:\Apps\firefox")]
        [TestCase(@"C:\Apps\chrome", @"**\chromium.exe")]
        [TestCase(@"**\chromium.exe", @"C:\Apps\chrome")]
        public void UnrelatedPlainPathTailsDoNotShadowFileNamePatterns(string earlier, string later)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { later };
            configuration.Proxies.Add(second);

            NoIssueWithPrefix(_validator.Validate(configuration), "APP_MATCH_SHADOWED");
        }


        [Test]
        public void OverlapWarningsAreSymmetricForAPatternCorpus()
        {
            var corpus = new[]
            {
                @"**\chrome*.exe", @"**\chrome_proxy.exe", @"**\chrome.exe", @"**\chrom?.exe",
                @"C:\Games\**", @"C:\", "chrome", "chrome.exe", @"C:\Games\chrome.exe",
                @"C:\Tools\chrome_proxy.exe", @"**\*.exe", @"?:\**",
                @"D:\Tools\12\*.exe", @"C:\Program Files\Vendor11\", @"C:\**",
                @"**\firefox.exe", @"C:\Games\*.exe", @"\Steam\", @"**\steam.exe",
                @"C:\Apps\chrome", @"C:\Apps\firefox", @"C:\Apps\chro", @"C:\Apps\",
                @"**\chromium.exe"
            };

            var mismatches = new System.Collections.Generic.List<string>();
            for (var i = 0; i < corpus.Length; i++)
            {
                for (var j = i + 1; j < corpus.Length; j++)
                {
                    var forward = HasShadow(corpus[i], corpus[j]);
                    var backward = HasShadow(corpus[j], corpus[i]);
                    if (forward != backward)
                        mismatches.Add(corpus[i] + " vs " + corpus[j] +
                                       " (forward=" + forward + ", backward=" + backward + ")");
                }
            }

            Assert.That(mismatches, Is.Empty, string.Join("; ", mismatches));
        }

        private bool HasShadow(string earlier, string later)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { later };
            configuration.Proxies.Add(second);
            return _validator.Validate(configuration).Issues.Any(issue => issue.Code == "APP_MATCH_SHADOWED");
        }

        [Test]
        public void ALeadingSpaceInAnApplicationNameIsAValidFileNameAndStillShadows()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { " tool" };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { " tool.exe" };
            configuration.Proxies.Add(second);

            var result = _validator.Validate(configuration);
            NoIssueWithPrefix(result, "APP_NAME_TRAILING_WHITESPACE");
            NoIssueWithPrefix(result, "APP_PATTERN_");
            HasIssue(result, "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [Test]
        public void ALeadingSpaceOnAPatternIsReportedOnlyAsWhitespace()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { @" C:\Games\**" };

            var result = _validator.ValidateRule(rule);
            HasIssue(result, "APP_PATTERN_SURROUNDING_WHITESPACE", ValidationSeverity.Warning);
            NoIssueWithPrefix(result, "APP_PATTERN_NOT_ANCHORED");
            NoIssueWithPrefix(result, "APP_PATTERN_EMPTY_SEGMENT");
        }

        [Test]
        public void LongPathPrefixedEntriesStaySubstringsWithoutWarnings()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { @"\\?\C:\LongDir\" };
            configuration.Excludes = new List<string> { @"\\?\UNC\vpnhost\share\" };

            var result = _validator.Validate(configuration);
            NoIssueWithPrefix(result, "APP_PATTERN_");
            NoIssueWithPrefix(result, "EXCLUSION_PATTERN_");
        }

        [Test]
        public void ASharePatternAfterALeadingGlobstarIsValidAndShadows()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { @"**\\fileserver\tools\**" };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { @"\\fileserver\tools\x.exe" };
            configuration.Proxies.Add(second);

            var result = _validator.Validate(configuration);
            NoIssueWithPrefix(result, "APP_PATTERN_");
            HasIssue(result, "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [Test]
        public void EmptySegmentPatternsDoNotShadowLaterEntries()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { @"C:\\Games\**" };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { @"C:\Games\x.exe" };
            configuration.Proxies.Add(second);

            var result = _validator.Validate(configuration);
            HasIssue(result, "APP_PATTERN_EMPTY_SEGMENT", ValidationSeverity.Warning);
            NoIssueWithPrefix(result, "APP_MATCH_SHADOWED");
        }

        [TestCase(@"**\*")]
        [TestCase(@"**\**\*")]
        [TestCase(@"?:\**")]
        [TestCase(@"*:\**")]
        [TestCase(@"*:\**\*")]
        [TestCase(@"**\*.exe")]
        [TestCase(@"C:\Games\chrome*.exe")]
        [TestCase(@"**\?:\**")]
        [TestCase(@"**\*.ex?")]
        public void BroadOrNamingPatternsShadowNameEntries(string earlier)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { "chrome" };
            configuration.Proxies.Add(second);

            HasIssue(_validator.Validate(configuration), "APP_MATCH_SHADOWED", ValidationSeverity.Warning);
        }

        [TestCase(@"\**\*")]
        [TestCase(@"\\**\*")]
        [TestCase(@"*:\*")]
        [TestCase(@"*\*")]
        [TestCase(@"C:\Games\*.exe")]
        [TestCase(@"C:\Games\*.ex?")]
        [TestCase(@"C:\Games\*e")]
        public void PatternsLimitedToSomeLocationsDoNotShadowNameEntries(string earlier)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { earlier };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { "chrome" };
            configuration.Proxies.Add(second);

            NoIssueWithPrefix(_validator.Validate(configuration), "APP_MATCH_SHADOWED");
        }

        [Test]
        public void ConsecutiveGlobstarsAreDuplicates()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { @"C:\Games\**", @"C:\Games\**\**" };

            HasIssue(_validator.ValidateRule(rule), "APP_MATCH_DUPLICATE", ValidationSeverity.Warning);
        }

        [Test]
        public void ForwardSlashesAreReportedAsAWarningAndDoNotFailValidation()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "C:/Tools/" };
            configuration.Excludes = new List<string> { "C:/Tools/legacy.exe" };
            var result = _validator.Validate(configuration);

            HasIssue(result, "APP_MATCH_SLASH_NORMALIZED", ValidationSeverity.Warning);
            HasIssue(result, "EXCLUSION_SLASH_NORMALIZED", ValidationSeverity.Warning);
            Assert.That(result.IsValid, Is.True);
            Assert.That(result.HasWarnings, Is.True);
            Assert.That(result.HasInfo, Is.False);
        }

        [TestCase("C:/")]
        [TestCase("/")]
        [TestCase(":/")]
        [TestCase("C:/**")]
        [TestCase("?:/**")]
        [TestCase("**/*")]
        [TestCase("**/*.exe")]
        [TestCase("**/*.ex?")]
        [TestCase("**/*.e*")]
        [TestCase("**/?:/**")]
        [TestCase("**/C:/**")]
        [TestCase("C:/**/*.ex?")]
        [TestCase("?:/*/**")]
        [TestCase("C*/**")]
        public void SlashEntriesThatBecomeADriveOrEveryPathAreWarnings(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { value };
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            HasIssue(result, "APP_MATCH_SLASH_NORMALIZED_BROAD", ValidationSeverity.Warning);
            HasIssue(result, "EXCLUSION_SLASH_NORMALIZED_BROAD", ValidationSeverity.Warning);
            Assert.That(result.Issues.Any(issue => issue.Code == "APP_MATCH_SLASH_NORMALIZED" ||
                                                   issue.Code == "EXCLUSION_SLASH_NORMALIZED"), Is.False);
        }

        [TestCase("//")]
        [TestCase("C://")]
        [TestCase("C:/Tools/")]
        [TestCase("C:/Games/**")]
        [TestCase("**/chrome.exe")]
        [TestCase("**/?.exe")]
        [TestCase("**/C:/*.exe")]
        [TestCase("**/?:/*")]
        public void NarrowerSlashEntriesAreWarningsNotBroad(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            HasIssue(result, "EXCLUSION_SLASH_NORMALIZED", ValidationSeverity.Warning);
            NoIssueWithPrefix(result, "EXCLUSION_SLASH_NORMALIZED_BROAD");
        }

        [TestCase(@"?:\**", false)]
        [TestCase(@"**\*", false)]
        [TestCase(@"**\*.exe", false)]
        [TestCase(@"*:\**\*.ex?", false)]
        [TestCase(@"C:\**", true)]
        [TestCase(@"**\C:\**", true)]
        [TestCase(@"c:\**\*.exe", true)]
        [TestCase(@"?:\*\**", false)]
        [TestCase(@"**\?:\*\**\*.exe", false)]
        [TestCase(@"C:\*\**", true)]
        [TestCase(@"C*\**", true)]
        [TestCase(@"C?\**", true)]
        [TestCase(@"C:*\**", true)]
        [TestCase(@"*C:\**", true)]
        public void BackslashPatternsThatReachADriveOrEveryProgramAreReported(string value, bool driveOnly)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { value };
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            HasIssue(result, "APP_PATTERN_BROAD", ValidationSeverity.Info);
            HasIssue(result, "EXCLUSION_PATTERN_BROAD", ValidationSeverity.Warning);
            var exclusion = result.Issues.Single(issue => issue.Code == "EXCLUSION_PATTERN_BROAD");
            Assert.That(exclusion.Message.Contains("on that drive"), Is.EqualTo(driveOnly));
            Assert.That(result.Issues.Any(issue => issue.Code.Contains("SLASH_NORMALIZED")), Is.False);
        }

        [TestCase(@"?:\*\**", true, false)]
        [TestCase(@"C:\*\**", true, true)]
        [TestCase(@"?:\**", false, false)]
        [TestCase(@"C:\**", false, true)]
        public void BroadPatternMessagesSayWhetherDriveRootProgramsAreIncluded(string value, bool skipsRoot, bool driveOnly)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value, value.Replace('\\', '/') };
            var result = _validator.Validate(configuration);

            foreach (var code in new[] { "EXCLUSION_PATTERN_BROAD", "EXCLUSION_SLASH_NORMALIZED_BROAD" })
            {
                var message = result.Issues.Single(issue => issue.Code == code).Message;
                Assert.That(message.Contains("every program in a folder"), Is.EqualTo(skipsRoot), message);
                Assert.That(message.Contains("directly in a drive root"), Is.EqualTo(skipsRoot), message);
                Assert.That(message.Contains("on that drive"), Is.EqualTo(driveOnly), message);
            }
        }

        [TestCase(@"C:\Games\**")]
        [TestCase(@"**\chrome.exe")]
        [TestCase(@"**\?.exe")]
        [TestCase(@"**\C:\*.exe")]
        [TestCase(@"?:\*")]
        [TestCase(@"\\**\Share\*.exe")]
        [TestCase(@"[CD]:\**")]
        [TestCase(@"C:\Games*\**")]
        [TestCase(@"**\C*\**")]
        [TestCase(@"**\C?\**")]
        public void NarrowerBackslashPatternsAreNotReportedAsBroad(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { value };
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            Assert.That(result.Issues.Any(issue => issue.Code == "APP_PATTERN_BROAD" ||
                                                   issue.Code == "EXCLUSION_PATTERN_BROAD"), Is.False);
        }

        [TestCase(@"C:\")]
        [TestCase(@"\")]
        public void PlainBroadSubstringsKeepTheirEarlierMeaningAndAreNotReportedAsBroadPatterns(string value)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { value };
            var result = _validator.Validate(configuration);

            Assert.That(result.Issues.Any(issue => issue.Code == "EXCLUSION_PATTERN_BROAD"), Is.False);
        }

        [Test]
        public void APlainPathWithALeadingSpaceBeforeItsDriveOrShareNeverMatches()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { @" C:\Tools\" };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { @"C:\Tools\x.exe" };
            configuration.Proxies.Add(second);
            configuration.Excludes = new List<string> { @"  \\server\share\" };

            var result = _validator.Validate(configuration);
            HasIssue(result, "APP_PATH_LEADING_WHITESPACE", ValidationSeverity.Warning);
            HasIssue(result, "EXCLUSION_PATH_LEADING_WHITESPACE", ValidationSeverity.Warning);
            NoIssueWithPrefix(result, "APP_MATCH_SHADOWED");
        }

        [Test]
        public void SeverityValuesKeepTheirNumbersAndDefault()
        {
            Assert.That((int)ValidationSeverity.Warning, Is.EqualTo(0));
            Assert.That((int)ValidationSeverity.Error, Is.EqualTo(1));
            Assert.That(default(ValidationSeverity), Is.EqualTo(ValidationSeverity.Warning));
        }

        [Test]
        public void OmittedProtocolsMeanBothAndUnknownProtocolsAreErrors()
        {
            var rule = TestModels.ValidRule();
            rule.SupportedProtocols = null;
            var omitted = _validator.ValidateRule(rule);
            Assert.That(omitted.IsValid, Is.True);
            Assert.That(ConfigurationValueParser.GetProtocols(null), Is.EqualTo(ProxyProtocolSelection.Both));

            rule.SupportedProtocols = new List<string> { "TCp", "typo" };
            HasIssue(_validator.ValidateRule(rule), "PROTOCOL_UNKNOWN", ValidationSeverity.Error);
            Assert.Throws<System.InvalidOperationException>(
                () => ConfigurationValueParser.GetProtocols(rule.SupportedProtocols));
        }

        [Test]
        public void ExplicitEmptyProtocolsRetainLegacyBothBehaviorWithWarning()
        {
            var rule = TestModels.ValidRule();
            rule.SupportedProtocols = new List<string>();

            var result = _validator.ValidateRule(rule);

            Assert.That(result.IsValid, Is.True);
            HasIssue(result, "PROTOCOLS_EMPTY_LEGACY", ValidationSeverity.Warning);
            Assert.That(ConfigurationValueParser.GetProtocols(rule.SupportedProtocols), Is.EqualTo(ProxyProtocolSelection.Both));
        }

        [Test]
        public void AddressFamilyRulesDistinguishOmittedEmptyAndUnknown()
        {
            var rule = TestModels.ValidRule();
            rule.SupportedAddressFamilies = null;
            Assert.That(_validator.ValidateRule(rule).IsValid, Is.True);
            Assert.That(
                ConfigurationValueParser.GetAddressFamilies(null),
                Is.EqualTo(ProxyAddressFamilySelection.Both));

            rule.SupportedAddressFamilies = new List<string>();
            HasIssue(_validator.ValidateRule(rule), "ADDRESS_FAMILIES_EMPTY", ValidationSeverity.Error);

            rule.SupportedAddressFamilies = new List<string> { "IPv5" };
            HasIssue(_validator.ValidateRule(rule), "ADDRESS_FAMILY_UNKNOWN", ValidationSeverity.Error);
        }

        [TestCase(null)]
        [TestCase("TCP")]
        [TestCase("plain")]
        [TestCase("SOCKS5")]
        [TestCase("TLS")]
        [TestCase("SOCKS5_TLS")]
        public void ExistingTransportAliasesAreAccepted(string transport)
        {
            var rule = TestModels.ValidRule();
            rule.Socks5Transport = transport;

            NoIssueWithPrefix(_validator.ValidateRule(rule), "TRANSPORT_");
        }

        [Test]
        public void InvalidTransportIsAnError()
        {
            var rule = TestModels.ValidRule();
            rule.Socks5Transport = "HTTPS";

            HasIssue(_validator.ValidateRule(rule), "TRANSPORT_UNKNOWN", ValidationSeverity.Error);
        }

        [Test]
        public void TlsCertificatePinsAreNormalizedForValidation()
        {
            var rule = TestModels.ValidRule();
            rule.Socks5Transport = "TLS";
            rule.TlsPinnedSha256 = string.Join(":", Enumerable.Repeat("aA", 32));
            Assert.That(_validator.ValidateRule(rule).IsValid, Is.True);

            rule.TlsPinnedSha256 = "not-a-pin";
            HasIssue(_validator.ValidateRule(rule), "TLS_PIN_INVALID", ValidationSeverity.Error);
        }

        [Test]
        public void InvalidCertificateModesProduceProminentWarnings()
        {
            var rule = TestModels.ValidRule();
            rule.Socks5Transport = "TLS";
            rule.TlsAllowInvalidCertificate = true;
            rule.TlsPinnedSha256 = null;
            HasIssue(_validator.ValidateRule(rule), "TLS_IDENTITY_VERIFICATION_DISABLED", ValidationSeverity.Warning);

            rule.TlsPinnedSha256 = new string('a', 64);
            HasIssue(_validator.ValidateRule(rule), "TLS_INVALID_CERTIFICATE_ALLOWED", ValidationSeverity.Warning);
        }

        [Test]
        public void TlsServerNameFallsBackToEndpointHost()
        {
            var rule = TestModels.ValidRule();
            rule.Socks5ProxyEndpoint = "fallback.example.com:443";
            rule.TlsServerName = " ";

            Assert.That(rule.EffectiveTlsServerName, Is.EqualTo("fallback.example.com"));
        }

        [Test]
        public void BlankExclusionsAndUnknownLogLevelAreWarnings()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Excludes = new List<string> { "valid", null, " " };
            configuration.LogLevel = "Verbose";

            var result = _validator.Validate(configuration);

            HasIssue(result, "EXCLUSION_BLANK", ValidationSeverity.Warning);
            HasIssue(result, "LOG_LEVEL_UNKNOWN", ValidationSeverity.Warning);
            Assert.That(result.IsValid, Is.True);
        }

        [Test]
        public void AllDisabledRulesRemainValidAndAreNotAnEmptyProxyList()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].Enabled = false;
            var second = TestModels.ValidRule();
            second.Enabled = false;
            configuration.Proxies.Add(second);

            var result = _validator.Validate(configuration);
            Assert.That(result.HasErrors, Is.False);
            NoIssueWithPrefix(result, "PROXIES_EMPTY");
            HasIssue(result, "PROXIES_ALL_DISABLED", ValidationSeverity.Warning);

            second.Enabled = true;
            NoIssueWithPrefix(_validator.Validate(configuration), "PROXIES_ALL_DISABLED");
        }

        [Test]
        public void AllDisabledWarningTreatsNullEntriesAsNotEnabled()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].Enabled = false;
            configuration.Proxies.Insert(0, null);

            var result = _validator.Validate(configuration);
            HasIssue(result, "PROXY_NULL", ValidationSeverity.Error);
            HasIssue(result, "PROXIES_ALL_DISABLED", ValidationSeverity.Warning);

            // Only null entries: PROXY_NULL alone, since there is no rule to enable.
            var onlyNull = TestModels.ValidConfiguration();
            onlyNull.Proxies[0] = null;
            NoIssueWithPrefix(_validator.Validate(onlyNull), "PROXIES_ALL_DISABLED");
        }

        [Test]
        public void IgnoredEnabledFlagIsAbbreviatedWithoutSplittingASurrogatePair()
        {
            var configuration = TestModels.ValidConfiguration();
            // The emoji's high surrogate is the last character a plain cut would keep.
            configuration.Proxies[0].IgnoredEnabledFlag = new string('a', 62) + "\U0001F600" + "tail";

            var issue = _validator.Validate(configuration).Issues.Single(item => item.Code == "ENABLED_FLAG_IGNORED");
            StringAssert.Contains(new string('a', 62) + "…", issue.Message);
            Assert.That(issue.Message.Any(char.IsSurrogate), Is.False);
        }

        [Test]
        public void DisabledRulesAreStillValidated()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].Enabled = false;
            configuration.Proxies[0].Socks5ProxyEndpoint = "";

            HasIssue(_validator.Validate(configuration), "ENDPOINT_MISSING", ValidationSeverity.Error);
        }

        [Test]
        public void DisabledRulesAreIgnoredForOverlapAndCatchAllOrdering()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "firefox" };
            configuration.Proxies[0].Enabled = false;
            var overlapping = TestModels.ValidRule();
            overlapping.AppNames = new List<string> { "firefox.exe" };
            configuration.Proxies.Add(overlapping);

            NoIssueWithPrefix(_validator.Validate(configuration), "APP_MATCH_SHADOWED");

            // Positive control: the same two rules, both enabled, do overlap.
            configuration.Proxies[0].Enabled = true;
            HasIssue(_validator.Validate(configuration), "APP_MATCH_SHADOWED", ValidationSeverity.Warning);

            // Duplicates within one rule are still reported when that rule is disabled.
            var duplicateInDisabled = TestModels.ValidConfiguration();
            duplicateInDisabled.Proxies[0].AppNames = new List<string> { "firefox", "FIREFOX" };
            duplicateInDisabled.Proxies[0].Enabled = false;
            HasIssue(_validator.Validate(duplicateInDisabled), "APP_MATCH_DUPLICATE", ValidationSeverity.Warning);

            var catchAllFirst = TestModels.ValidConfiguration();
            catchAllFirst.Proxies[0].AppNames = new List<string> { string.Empty };
            var laterDisabled = TestModels.ValidRule();
            laterDisabled.Enabled = false;
            catchAllFirst.Proxies.Add(laterDisabled);
            NoIssueWithPrefix(_validator.Validate(catchAllFirst), "CATCH_ALL_NOT_LAST");
            laterDisabled.Enabled = true;
            HasIssue(_validator.Validate(catchAllFirst), "CATCH_ALL_NOT_LAST", ValidationSeverity.Warning);

            // With an inheriting rule the warning explains both orders.
            var catchAllFirstWithInheritance = TestModels.ValidConfiguration();
            catchAllFirstWithInheritance.Proxies[0].AppNames = new List<string> { string.Empty };
            var inheriting = TestModels.ValidRule();
            inheriting.AppNames = new List<string> { "codex" };
            inheriting.IncludeChildren = true;
            catchAllFirstWithInheritance.Proxies.Add(inheriting);
            var inheritanceIssue = _validator.Validate(catchAllFirstWithInheritance).Issues
                .Single(issue => issue.Code == "CATCH_ALL_NOT_LAST");
            Assert.That(inheritanceIssue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            StringAssert.Contains("includeChildren", inheritanceIssue.Message);
            StringAssert.Contains("Move it last", inheritanceIssue.Message);
            var plainIssue = _validator.Validate(catchAllFirst).Issues.Single(issue => issue.Code == "CATCH_ALL_NOT_LAST");
            StringAssert.DoesNotContain("includeChildren", plainIssue.Message);
            // A disabled inheriting rule does not count; the rule after the catch-all still does.
            inheriting.Enabled = false;
            catchAllFirstWithInheritance.Proxies.Add(TestModels.ValidRule());
            StringAssert.DoesNotContain("includeChildren", _validator.Validate(catchAllFirstWithInheritance).Issues
                .Single(issue => issue.Code == "CATCH_ALL_NOT_LAST").Message);

            var disabledCatchAll = TestModels.ValidConfiguration();
            disabledCatchAll.Proxies[0].AppNames = new List<string> { string.Empty };
            disabledCatchAll.Proxies[0].Enabled = false;
            disabledCatchAll.Proxies.Add(TestModels.ValidRule());
            NoIssueWithPrefix(_validator.Validate(disabledCatchAll), "CATCH_ALL_NOT_LAST");
            NoIssueWithPrefix(_validator.Validate(disabledCatchAll), "MULTIPLE_CATCH_ALL_RULES");
        }

        private static void HasIssue(ValidationResult result, string code, ValidationSeverity severity)
        {
            Assert.That(
                result.Issues.Any(issue => issue.Code == code && issue.Severity == severity),
                Is.True,
                "Expected " + severity + " issue " + code + ". Actual: " +
                string.Join(", ", result.Issues.Select(issue => issue.Code)));
        }

        private static void NoIssueWithPrefix(ValidationResult result, string prefix)
        {
            Assert.That(
                result.Issues.Any(issue => issue.Code.StartsWith(prefix, System.StringComparison.Ordinal)),
                Is.False,
                "Unexpected issue: " + string.Join(", ", result.Issues.Select(issue => issue.Code)));
        }
    }
}
