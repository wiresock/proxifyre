using Newtonsoft.Json.Linq;
using NUnit.Framework;
using ProxiFyre.Configuration;
using System.Collections.Generic;
using System.Linq;

namespace ProxiFyre.Tests
{
    /// <summary>
    /// The per-rule "includeChildren" flag (child-process inheritance): loading, saving, cloning,
    /// normalizing, and the validator's reports.
    /// </summary>
    [TestFixture]
    public sealed class IncludeChildrenConfigurationTests
    {
        private readonly ConfigurationSerializer _serializer = new ConfigurationSerializer();
        private readonly ConfigurationValidator _validator = new ConfigurationValidator();

        private const string Endpoint = @"""socks5ProxyEndpoint"":""127.0.0.1:1080""";

        private ProxiFyreConfiguration Load(string ruleProperties)
        {
            return _serializer.Deserialize(@"{""proxies"":[{" + ruleProperties + "," + Endpoint + "}]}");
        }

        private static IEnumerable<ValidationIssue> IssuesWithCode(ProxiFyreConfiguration configuration, string code)
        {
            return new ConfigurationValidator().Validate(configuration).Issues.Where(issue => issue.Code == code);
        }

        [Test]
        public void MissingFlagIsOffAndIsNotWritten()
        {
            var configuration = Load(@"""appNames"":[""codex""]");
            Assert.That(configuration.Proxies[0].IncludeChildren, Is.False);
            Assert.That(configuration.Proxies[0].IgnoredIncludeChildrenFlag, Is.Null);

            var saved = JObject.Parse(_serializer.Serialize(configuration))["proxies"][0];
            Assert.That(saved["includeChildren"], Is.Null, "a 2.9.0-shaped file stays 2.9.0-shaped");
        }

        [Test]
        public void TrueRoundTripsAndIsWrittenAsABoolean()
        {
            var configuration = Load(@"""appNames"":[""codex""],""includeChildren"":true");
            Assert.That(configuration.Proxies[0].IncludeChildren, Is.True);

            var json = _serializer.Serialize(configuration);
            var saved = JObject.Parse(json)["proxies"][0]["includeChildren"];
            Assert.That(saved.Type, Is.EqualTo(JTokenType.Boolean));
            Assert.That((bool)saved, Is.True);
            Assert.That(_serializer.Deserialize(json).Proxies[0].IncludeChildren, Is.True);
        }

        [Test]
        public void FalseAndNullMeanOffAndAreNotWritten()
        {
            foreach (var value in new[] { "false", "null" })
            {
                var configuration = Load(@"""appNames"":[""codex""],""includeChildren"":" + value);
                Assert.That(configuration.Proxies[0].IncludeChildren, Is.False, value);
                Assert.That(configuration.Proxies[0].IgnoredIncludeChildrenFlag, Is.Null, value);
                Assert.That(configuration.Proxies[0].ExtensionData == null ||
                            !configuration.Proxies[0].ExtensionData.ContainsKey("includeChildren"), Is.True, value);
                Assert.That(JObject.Parse(_serializer.Serialize(configuration))["proxies"][0]["includeChildren"],
                    Is.Null, value);
            }
        }

        [TestCase(@"""true""", true)]
        [TestCase(@""" TRUE """, true)]
        [TestCase(@"""False""", false)]
        public void BooleanStringsAreAcceptedAndSavedAsBooleans(string value, bool expected)
        {
            var configuration = Load(@"""appNames"":[""codex""],""includeChildren"":" + value);
            Assert.That(configuration.Proxies[0].IncludeChildren, Is.EqualTo(expected));
            Assert.That(configuration.Proxies[0].IgnoredIncludeChildrenFlag, Is.Null);
            var saved = JObject.Parse(_serializer.Serialize(configuration))["proxies"][0]["includeChildren"];
            if (expected)
                Assert.That(saved.Type, Is.EqualTo(JTokenType.Boolean));
            else
                Assert.That(saved, Is.Null);
        }

        [Test]
        public void PropertyNameIsMatchedCaseInsensitively()
        {
            var configuration = Load(@"""appNames"":[""codex""],""IncludeChildren"":true");
            Assert.That(configuration.Proxies[0].IncludeChildren, Is.True);
        }

        [TestCase(@"""yes""")]
        [TestCase("1")]
        [TestCase("0")]
        [TestCase("[]")]
        [TestCase("{}")]
        public void NonBooleanValuesAreIgnoredAndReported(string value)
        {
            var configuration = Load(@"""appNames"":[""codex""],""includeChildren"":" + value);
            var rule = configuration.Proxies[0];
            Assert.That(rule.IncludeChildren, Is.False, "an ignored value keeps children excluded");
            Assert.That(rule.IgnoredIncludeChildrenFlag, Is.EqualTo(@"""includeChildren"":" + value));
            Assert.That(rule.Enabled, Is.True, "the rule itself still loads and runs");
            Assert.That(rule.IgnoredEnabledFlag, Is.Null);

            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_IGNORED").Single();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("proxies[0].includeChildren"));
            Assert.That(issue.ProxyRuleIndex, Is.EqualTo(0));
            Assert.That(_validator.Validate(configuration).IsValid, Is.True);

            var saved = (JObject)JObject.Parse(_serializer.Serialize(configuration))["proxies"][0];
            Assert.That(saved.Properties().Any(p => string.Equals(p.Name, "includeChildren",
                System.StringComparison.OrdinalIgnoreCase)), Is.False, "the ignored value is not written back");
        }

        [Test]
        public void KeysDifferingOnlyInCaseAreIgnored()
        {
            var configuration = Load(@"""appNames"":[""codex""],""includeChildren"":true,""INCLUDECHILDREN"":false");
            Assert.That(configuration.Proxies[0].IncludeChildren, Is.False);
            Assert.That(configuration.Proxies[0].IgnoredIncludeChildrenFlag, Is.Not.Null);
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_IGNORED").Count(), Is.EqualTo(1));
        }

        [Test]
        public void IgnoredFlagStaysOnItsRuleAndIsIndependentOfTheEnabledFlag()
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""appNames"":[""a""],""enabled"":1," + Endpoint + @"}," +
                @"{""appNames"":[""b""],""includeChildren"":""on""," + Endpoint + @"}]}");
            Assert.That(configuration.Proxies[0].IgnoredEnabledFlag, Is.Not.Null);
            Assert.That(configuration.Proxies[0].IgnoredIncludeChildrenFlag, Is.Null);
            Assert.That(configuration.Proxies[1].IgnoredEnabledFlag, Is.Null);
            Assert.That(configuration.Proxies[1].IgnoredIncludeChildrenFlag, Is.EqualTo(@"""includeChildren"":""on"""));
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_IGNORED").Single().ProxyRuleIndex, Is.EqualTo(1));
        }

        [Test]
        public void NullProxiesValueDropsIgnoredFlagsOfEarlierLists()
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""appNames"":[""a""],""includeChildren"":2," + Endpoint + @"}]," +
                @"""Proxies"":null,""PROXIES"":[{""appNames"":[""b""]," + Endpoint + @"}]}");
            CollectionAssert.AreEqual(new[] { "b" }, configuration.Proxies.Select(rule => rule.AppNames[0]));
            Assert.That(configuration.Proxies[0].IgnoredIncludeChildrenFlag, Is.Null);
        }

        [Test]
        public void CloneKeepsTheFlagAndAnIgnoredValue()
        {
            var on = Load(@"""appNames"":[""codex""],""includeChildren"":true").Proxies[0];
            Assert.That(_serializer.CloneRule(on).IncludeChildren, Is.True);

            var ignored = Load(@"""appNames"":[""codex""],""includeChildren"":""maybe""").Proxies[0];
            var clone = _serializer.CloneRule(ignored);
            Assert.That(clone.IncludeChildren, Is.False);
            Assert.That(clone.IgnoredIncludeChildrenFlag, Is.EqualTo(ignored.IgnoredIncludeChildrenFlag));
        }

        [Test]
        public void NormalizerKeepsTheFlag()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].IncludeChildren = true;
            var normalized = new ConfigurationNormalizer().Normalize(configuration);
            Assert.That(normalized.Proxies[0].IncludeChildren, Is.True);

            configuration.Proxies[0].IncludeChildren = false;
            Assert.That(new ConfigurationNormalizer().Normalize(configuration).Proxies[0].IncludeChildren, Is.False);
        }

        [Test]
        public void AnOrdinaryApplicationRuleWithTheFlagHasNoReports()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex", @"C:\Tools\Codex\**" };
            configuration.Proxies[0].IncludeChildren = true;

            var codes = _validator.Validate(configuration).Issues.Select(issue => issue.Code).ToList();
            Assert.That(codes.Where(code => code.StartsWith("INCLUDE_CHILDREN")), Is.Empty);
        }

        [Test]
        public void FlagOnADisabledRuleIsReportedAsAWarning()
        {
            var configuration = TestModels.ValidConfiguration();
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { "codex" };
            second.IncludeChildren = true;
            second.Enabled = false;
            configuration.Proxies.Add(second);

            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_RULE_DISABLED").Single();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("proxies[1].includeChildren"));
            Assert.That(issue.ProxyRuleIndex, Is.EqualTo(1));

            second.Enabled = true;
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_RULE_DISABLED"), Is.Empty);
        }

        [Test]
        public void FlagWithoutAnApplicationMatchHasNoEffect()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "" };
            configuration.Proxies[0].IncludeChildren = true;

            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_NO_EFFECT").Single();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Info));
            StringAssert.Contains("catch-all", issue.Message);

            configuration.Proxies[0].AppNames = new List<string> { "codex", "" };
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_NO_EFFECT"), Is.Empty,
                "a named entry beside the catch-all is inherited");

            configuration.Proxies[0].IncludeChildren = false;
            configuration.Proxies[0].AppNames = new List<string> { "" };
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_NO_EFFECT"), Is.Empty);
        }

        [TestCase("explorer")]
        [TestCase("Explorer.EXE")]
        [TestCase(@"C:\Windows\explorer.exe")]
        [TestCase("C:/Windows/System32/cmd.exe")]
        [TestCase("powershell")]
        [TestCase("pwsh.exe")]
        [TestCase("svchost")]
        [TestCase("WindowsTerminal.exe")]
        public void BroadRootsAreWarned(string entry)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex", entry };
            configuration.Proxies[0].IncludeChildren = true;

            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_BROAD_ROOT").Single();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("proxies[0].includeChildren"));
            StringAssert.Contains(entry, issue.Message);
            Assert.That(_validator.Validate(configuration).IsValid, Is.True, "a warning, not an error");
        }

        [TestCase(@"C:\Windows\System32\")]
        [TestCase(@"C:\Windows\System32\**")]
        [TestCase(@"C:\Windows\*.exe")]
        [TestCase(@"C:\**")]
        [TestCase(@"?:\**")]
        [TestCase(@"**\*")]
        [TestCase(@"D:\Windows\System32\")]
        [TestCase(@"C:\Program Files\PowerShell\**")]
        [TestCase("C:/Windows/System32/**")]
        public void BroadFoldersAndPatternsAreWarned(string entry)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { entry };
            configuration.Proxies[0].IncludeChildren = true;

            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_BROAD_ROOT").Single();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("proxies[0].includeChildren"));
            StringAssert.Contains(entry, issue.Message);
            StringAssert.Contains(".exe", issue.Message, "names a program the entry reaches");
            Assert.That(_validator.Validate(configuration).IsValid, Is.True, "a warning, not an error");

            configuration.Proxies[0].IncludeChildren = false;
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_BROAD_ROOT"), Is.Empty,
                "only with the flag");
        }

        [TestCase(@"C:\Program Files\Codex\**")]
        [TestCase(@"C:\Tools\**")]
        [TestCase(@"C:\Users\*\AppData\Local\Programs\Codex\codex.exe")]
        [TestCase(@"C:\Games\")]
        [TestCase(@"D:\Tools\cmd\**")]
        public void NarrowFoldersAndPatternsAreNotWarned(string entry)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { entry };
            configuration.Proxies[0].IncludeChildren = true;
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_BROAD_ROOT"), Is.Empty);
        }

        [Test]
        public void TheFlagCountsOnlyOnEnabledRulesWithANamedEntry()
        {
            var rule = TestModels.ValidRule();
            rule.AppNames = new List<string> { "codex" };
            Assert.That(ConfigurationValidator.RuleUsesInheritance(rule), Is.False, "flag off");

            rule.IncludeChildren = true;
            Assert.That(ConfigurationValidator.RuleUsesInheritance(rule), Is.True);
            Assert.That(ConfigurationValidator.UsesInheritance(new[] { rule }), Is.True);

            rule.AppNames = new List<string> { "", "codex" };
            Assert.That(ConfigurationValidator.RuleUsesInheritance(rule), Is.True, "a named entry beside the catch-all");

            rule.AppNames = new List<string> { "" };
            Assert.That(ConfigurationValidator.RuleUsesInheritance(rule), Is.False, "catch-all only");
            rule.AppNames = new List<string> { " " };
            Assert.That(ConfigurationValidator.RuleUsesInheritance(rule), Is.False, "blank entry");
            rule.AppNames = null;
            Assert.That(ConfigurationValidator.RuleUsesInheritance(rule), Is.False, "no entries");

            rule.AppNames = new List<string> { "codex" };
            rule.Enabled = false;
            Assert.That(ConfigurationValidator.RuleUsesInheritance(rule), Is.False, "disabled");
            Assert.That(ConfigurationValidator.UsesInheritance(new[] { rule }), Is.False);
            Assert.That(ConfigurationValidator.RuleUsesInheritance(null), Is.False);
        }

        private static ProxiFyreConfiguration FolderThenIncludeChildren(string folder, string application,
            bool includeChildren = true)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { folder };
            var second = TestModels.ValidRule();
            second.AppNames = new List<string> { application };
            second.IncludeChildren = includeChildren;
            configuration.Proxies.Add(second);
            return configuration;
        }

        [TestCase(@"C:\Tools\**")]
        [TestCase(@"C:\Tools\")]
        [TestCase(@"C:\Tools")]
        [TestCase(@"C:\Tools\*")]
        [TestCase(@"C:\Tools\codex\")]
        [TestCase(@"**\codex\**")]
        [TestCase(@"D:\Games\**")]
        [TestCase("C:/Tools/**")]
        public void AnEarlierFolderThatMayContainTheApplicationIsWarned(string folder)
        {
            var issue = IssuesWithCode(FolderThenIncludeChildren(folder, "codex"),
                "INCLUDE_CHILDREN_MAY_BE_SHADOWED").Single();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("proxies[1].appNames[0]"));
            StringAssert.Contains(folder, issue.Message);
            StringAssert.Contains("earlier rule 1", issue.Message);
            StringAssert.Contains("Put includeChildren rules before folder rules.", issue.Message);
        }

        [TestCase(@"C:\Tools\chrome.exe")]
        [TestCase(@"C:\Games\*.dll")]
        [TestCase(@"**\chrome.exe")]
        public void AnEarlierEntryThatNamesAnotherProgramIsNotWarned(string folder)
        {
            var configuration = FolderThenIncludeChildren(folder, "codex");
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty);
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Is.Empty,
                "a literal extension other than .exe names no program");
        }

        [TestCase(@"C:\Tools\**", @"**\codex.exe")]
        [TestCase(@"C:\Tools\", @"**\codex.exe")]
        [TestCase(@"\Steam\", @"**\codex.exe")]
        [TestCase(@"C:\Tools\**", @"**\codex*.exe")]
        [TestCase(@"C:\Tools\**", @"**\CODEX.EXE")]
        public void ALaterFileNameOnlyPatternIsWarnedLikeAName(string folder, string pattern)
        {
            var issue = IssuesWithCode(FolderThenIncludeChildren(folder, pattern),
                "INCLUDE_CHILDREN_MAY_BE_SHADOWED").Single();
            Assert.That(issue.Path, Is.EqualTo("proxies[1].appNames[0]"));
            StringAssert.Contains(folder, issue.Message);
        }

        [TestCase(@"C:\Tools\chrome.exe", @"**\codex.exe")]
        [TestCase(@"C:\Tools\chrome.exe", @"\Codex\codex.exe")]
        public void AnEarlierEntryForAnotherProgramDoesNotShadowALaterPathEntry(string earlier, string later)
        {
            var configuration = FolderThenIncludeChildren(earlier, later);
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty);
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Is.Empty);
        }

        [Test]
        public void AFolderThatCoversALaterFullPathIsReportedAsShadowedNotAsMaybe()
        {
            var configuration = FolderThenIncludeChildren(@"C:\Tools\**", @"C:\Tools\codex.exe");
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Has.Exactly(1).Items,
                "the path is inside the folder, so the earlier rule certainly routes it");
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty,
                "reported once, as the certain overlap");
        }

        [TestCase(@"C:\Tools\firefox\setup.msi")]
        [TestCase(@"C:\Users\me\AppData\Roaming\npm\codex.cmd")]
        [TestCase(@"C:\Tools\run.bat")]
        [TestCase(@"C:\Tools\run.PS1")]
        [TestCase(@"C:\Tools\lib.dll")]
        [TestCase(@"C:\Users\me\Desktop\Codex.lnk")]
        public void AFileWithAnotherExtensionIsNotAFolderAndIsNotWarned(string file)
        {
            var configuration = FolderThenIncludeChildren(file, "codex");
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty);
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Is.Empty);
        }

        [TestCase(@"C:\Users\me\.cargo")]
        [TestCase(@"C:\Tools\node-v20.10.0-win-x64")]
        [TestCase(@"C:\Tools\v1.2")]
        public void AFolderWhoseNameHasDotsIsWarned(string folder)
        {
            Assert.That(IssuesWithCode(FolderThenIncludeChildren(folder, "codex"),
                "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Not.Empty);
        }

        [TestCase(@"C:\Program Files\", @"\Codex\codex.exe")]
        [TestCase(@"C:\Program Files\", @"\codex.exe")]
        [TestCase(@"C:\Program Files\", @"Codex\CODEX.EXE")]
        [TestCase(@"C:\Program Files\", @"\Codex\codex")]
        [TestCase(@"C:\Tools\*.exe", @"\Codex\codex.exe")]
        [TestCase(@"D:\Tools\", @"?:\**\codex.exe")]
        public void ALaterPathThatIsNotTiedToADriveIsComparedByItsFileName(string earlier, string later)
        {
            var configuration = FolderThenIncludeChildren(earlier, later);
            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED").Single();
            Assert.That(issue.Path, Is.EqualTo("proxies[1].appNames[0]"));
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Is.Empty);
        }

        [TestCase(@"C:\", @"\Codex\codex.exe")]
        [TestCase(@"\", @"\Codex\codex.exe")]
        [TestCase(@":\", @"Codex\codex.exe")]
        [TestCase(@"C:\Program Files\**", @"\Codex\codex.exe")]
        public void AnEarlierEntryThatReachesEveryPathOfADriveShadowsALaterPathThatIsNotTiedToADrive(string earlier, string later)
        {
            var configuration = FolderThenIncludeChildren(earlier, later);
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Has.Exactly(1).Items,
                "reported as for a name: a drive-wide entry is in every path on the drive");
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty);
        }

        [TestCase(@"C:\Program Files\", @"D:\Apps\codex.exe")]
        [TestCase(@"C:\Program Files\", @"\\server\share\codex.exe")]
        [TestCase(@"C:\Tools\chrome.exe", @"\Codex\codex.exe")]
        [TestCase(@"C:\Tools\", @"\Codex\")]
        [TestCase(@"\\server\share\", @"?:\**\codex.exe")]
        [TestCase(@"D:\Tools\", @"C:\Tools\codex.exe")]
        public void APathThatCannotBeInsideTheEarlierEntryIsNotWarned(string earlier, string later)
        {
            var configuration = FolderThenIncludeChildren(earlier, later);
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty);
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Is.Empty);
        }

        [TestCase("codex.cli")]
        [TestCase("python3.12")]
        [TestCase("CODEX.CLI")]
        [TestCase(@"**\codex.*")]
        [TestCase(@"**\codex.e?e")]
        [TestCase(@"**\python3.12.exe")]
        public void DottedNamesAndWildcardFileNamesAreComparedWithAnEarlierExePattern(string later)
        {
            var configuration = FolderThenIncludeChildren(@"C:\Tools\*.exe", later);
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Has.Exactly(1).Items);
        }

        [TestCase(@"C:\Tools\*.exe", @"**\codex.dll")]
        [TestCase(@"C:\Tools\*.dll", "codex.cli")]
        [TestCase(@"C:\Tools\*.dll", @"**\codex.e?e")]
        [TestCase(@"C:\Tools\*.exe", @"**\codex")]
        public void ADottedNameOrPatternThatNoEarlierFileNameCanMatchIsNotWarned(string earlier, string later)
        {
            Assert.That(IssuesWithCode(FolderThenIncludeChildren(earlier, later),
                "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty);
        }

        [Test]
        public void AFileNamePatternIsNotComparedLikeANameWithAnyExtension()
        {
            // "**\codex" matches only a file named exactly "codex"; "**\codex.exe" never is one.
            var configuration = FolderThenIncludeChildren(@"**\codex.exe", @"**\codex");
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty);
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Is.Empty);

            // The name entry "codex" does match codex.exe, so that pair is a certain overlap.
            var named = FolderThenIncludeChildren(@"**\codex.exe", "codex");
            Assert.That(IssuesWithCode(named, "APP_MATCH_SHADOWED"), Has.Exactly(1).Items);
        }

        [Test]
        public void AShadowedRuleWhoseEarlierRuleAlsoIncludesChildrenNamesTheInheritedProxy()
        {
            var configuration = FolderThenIncludeChildren("codex", "codex");
            configuration.Proxies[0].IncludeChildren = true;
            var both = IssuesWithCode(configuration, "APP_MATCH_SHADOWED").Single();
            StringAssert.Contains("inherit through rule 1's includeChildren, using its proxy", both.Message);
            StringAssert.Contains("move this rule before rule 1", both.Message);
            StringAssert.DoesNotContain("either", both.Message);

            configuration.Proxies[0].IncludeChildren = false;
            var plain = IssuesWithCode(configuration, "APP_MATCH_SHADOWED").Single();
            StringAssert.Contains("only the rule that routes a process passes its child processes on", plain.Message);
            StringAssert.DoesNotContain("using its proxy", plain.Message);
        }

        [Test]
        public void TheAdviceDependsOnWhetherTheEarlierFolderRuleIncludesChildren()
        {
            var plain = IssuesWithCode(FolderThenIncludeChildren(@"C:\Tools\**", "codex"),
                "INCLUDE_CHILDREN_MAY_BE_SHADOWED").Single();
            StringAssert.Contains("Put includeChildren rules before folder rules.", plain.Message);

            var configuration = FolderThenIncludeChildren(@"C:\Tools\**", "codex");
            configuration.Proxies[0].IncludeChildren = true;
            var both = IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED").Single();
            StringAssert.DoesNotContain("Put includeChildren rules before folder rules.", both.Message);
            StringAssert.Contains("inherit through that rule's includeChildren", both.Message);
            StringAssert.Contains("using its proxy instead of this rule's", both.Message);
        }

        [Test]
        public void TheFolderWarningNeedsTheFlagAndEnabledRules()
        {
            Assert.That(IssuesWithCode(FolderThenIncludeChildren(@"C:\Tools\**", "codex", false),
                "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty, "no includeChildren");

            var disabledLater = FolderThenIncludeChildren(@"C:\Tools\**", "codex");
            disabledLater.Proxies[1].Enabled = false;
            Assert.That(IssuesWithCode(disabledLater, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty, "later rule disabled");

            var disabledEarlier = FolderThenIncludeChildren(@"C:\Tools\**", "codex");
            disabledEarlier.Proxies[0].Enabled = false;
            Assert.That(IssuesWithCode(disabledEarlier, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty, "earlier rule disabled");

            var reversed = TestModels.ValidConfiguration();
            reversed.Proxies[0].AppNames = new List<string> { "codex" };
            reversed.Proxies[0].IncludeChildren = true;
            var folder = TestModels.ValidRule();
            folder.AppNames = new List<string> { @"C:\Tools\**" };
            reversed.Proxies.Add(folder);
            Assert.That(IssuesWithCode(reversed, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty,
                "a folder rule after the includeChildren rule shadows nothing of it");

            var catchAllOnly = FolderThenIncludeChildren(@"C:\Tools\**", "");
            Assert.That(IssuesWithCode(catchAllOnly, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty, "catch-all only");
        }

        [TestCase(@"C:\Tools\codex.exe")]
        [TestCase(@"**\codex.*")]
        [TestCase(@"C:\**")]
        public void ACertainOverlapIsReportedOnceAsShadowed(string earlier)
        {
            var configuration = FolderThenIncludeChildren(earlier, "codex");
            Assert.That(IssuesWithCode(configuration, "APP_MATCH_SHADOWED"), Is.Not.Empty);
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_MAY_BE_SHADOWED"), Is.Empty);
        }

        [Test]
        public void AShadowedRuleWithTheFlagSaysItsChildrenAreNotRoutedByIt()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies.Add(TestModels.ValidRule());
            configuration.Proxies[1].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].IncludeChildren = false;
            configuration.Proxies[1].IncludeChildren = true;

            var shadowed = IssuesWithCode(configuration, "APP_MATCH_SHADOWED").Single();
            StringAssert.Contains("child process", shadowed.Message);

            configuration.Proxies[1].IncludeChildren = false;
            StringAssert.DoesNotContain("child process", IssuesWithCode(configuration, "APP_MATCH_SHADOWED").Single().Message);
        }

        [TestCase("cmdtool")]
        [TestCase("explorer-helper.exe")]
        [TestCase(@"C:\Tools\cmd\**")]
        public void ApplicationsThatOnlyResembleBroadRootsAreNotWarned(string entry)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { entry };
            configuration.Proxies[0].IncludeChildren = true;
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_BROAD_ROOT"), Is.Empty);
        }

        [Test]
        public void BroadRootsWithoutTheFlagAreNotWarned()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "explorer", "cmd" };
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_BROAD_ROOT"), Is.Empty);
        }

        [TestCase("cmd")]
        [TestCase("CMD.EXE")]
        [TestCase("powershell")]
        [TestCase("shell")]
        [TestCase("exe")]
        public void ExcludingAShellBreaksTheChainAndIsWarned(string exclusion)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].IncludeChildren = true;
            configuration.Excludes = new List<string> { "unrelated", exclusion };

            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN").First();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("excludes[1]"));
            Assert.That(issue.ProxyRuleIndex, Is.Null);
            StringAssert.Contains("inherit", issue.Message);
            Assert.That(_validator.Validate(configuration).IsValid, Is.True, "a warning, not an error");
        }

        [Test]
        public void ExclusionsOfOtherProgramsAndPathEntriesAreNotWarned()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].IncludeChildren = true;
            configuration.Excludes = new List<string>
            {
                "chrome", "", "C:/Tools/**", "*cmd*", @"C:\Program Files\Google\", @"C:\Windows\System32\notepad.exe",
                @"C:\Windows\*.exe", @"D:\Games\**", @"\\server\share\"
            };

            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN"), Is.Empty);
        }

        [TestCase(@"C:\Windows\System32\", "cmd")]
        [TestCase(@"c:/windows/system32", "cmd")]
        [TestCase(@"\System32\", "cmd")]
        [TestCase(@"D:\Windows\System32\", "cmd")]
        [TestCase(@"C:\Windows\**", "cmd")]
        [TestCase(@"C:\Windows\System32\WindowsPowerShell\", "powershell")]
        [TestCase(@"C:\Program Files\PowerShell\", "pwsh")]
        [TestCase(@"C:\Program Files\PowerShell\*\pwsh.exe", "pwsh")]
        [TestCase(@"\Git\usr\bin\", "bash")]
        [TestCase(@"C:\Program Files\WindowsApps\**", "windowsterminal")]
        public void PathExclusionsCoveringAShellBreakTheChainAndAreWarned(string exclusion, string shell)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].IncludeChildren = true;
            configuration.Excludes = new List<string> { "unrelated", exclusion };

            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN").Single();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("excludes[1]"));
            StringAssert.Contains(shell + ".exe", issue.Message);
        }

        [Test]
        public void PathExclusionsCoveringAShellAreNotWarnedWithoutAnActiveIncludeChildrenRule()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Excludes = new List<string> { @"C:\Windows\System32\" };

            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN"), Is.Empty);
        }

        [Test]
        public void NamedEntriesBesideTheCatchAllAreRedundantOnlyWithoutIncludeChildren()
        {
            StringAssert.Contains("redundant", ConfigurationValidator.NamedEntriesBesideCatchAllMessage(false));
            // While a rule (this one or another) uses includeChildren, named entries count: they are
            // inheritance roots here, or direct matches that win over an ancestor's rule.
            Assert.That(ConfigurationValidator.NamedEntriesBesideCatchAllMessage(true), Is.Null);
        }

        [TestCase("svchost")]
        [TestCase("lsass.exe")]
        [TestCase("services")]
        [TestCase("wininit")]
        [TestCase("explorer")]
        public void ExcludingASystemProcessDoesNotBreakAChainAndIsNotWarned(string exclusion)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Proxies[0].IncludeChildren = true;
            configuration.Excludes = new List<string> { exclusion };

            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN"), Is.Empty);
        }

        [Test]
        public void ExcludingAShellIsNotWarnedWithoutAnActiveIncludeChildrenRule()
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            configuration.Excludes = new List<string> { "cmd" };

            // No rule includes children.
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN"), Is.Empty);

            // The rule that does is disabled, or has only the catch-all.
            configuration.Proxies[0].IncludeChildren = true;
            configuration.Proxies[0].Enabled = false;
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN"), Is.Empty);
            configuration.Proxies[0].Enabled = true;
            configuration.Proxies[0].AppNames = new List<string> { "" };
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN"), Is.Empty);

            configuration.Proxies[0].AppNames = new List<string> { "codex" };
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN").Count(), Is.EqualTo(1));
        }

        private static ProxiFyreConfiguration RuleWithExclusion(string application, params string[] exclusions)
        {
            var configuration = TestModels.ValidConfiguration();
            configuration.Proxies[0].AppNames = new List<string> { application };
            configuration.Proxies[0].IncludeChildren = true;
            configuration.Excludes = new List<string>(exclusions);
            return configuration;
        }

        [TestCase("codex", "codex")]
        [TestCase("codex", "CODEX.EXE")]
        [TestCase("codex", "code")]
        [TestCase("codex", "odex.ex")]
        [TestCase("codex.exe", "codex")]
        [TestCase("codex", @"\codex.exe")]
        [TestCase("codex", @"**\codex.exe")]
        [TestCase("codex", @"**\*.exe")]
        [TestCase("codex", @"\")]
        [TestCase(@"**\codex.exe", "codex")]
        [TestCase(@"C:\Tools\codex.exe", "codex")]
        [TestCase(@"C:\Tools\codex.exe", @"C:\Tools\")]
        [TestCase(@"C:\Tools\codex.exe", @"C:\**")]
        [TestCase(@"C:\Tools\codex.exe", @"Tools\codex")]
        [TestCase(@"\Codex\codex.exe", "codex.exe")]
        public void ExcludingTheApplicationOfAnIncludeChildrenRuleIsWarned(string application, string exclusion)
        {
            var configuration = RuleWithExclusion(application, "unrelated", exclusion);
            var issue = IssuesWithCode(configuration, "INCLUDE_CHILDREN_APP_EXCLUDED").Single();
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("proxies[0].appNames[0]"));
            Assert.That(issue.ProxyRuleIndex, Is.EqualTo(0));
            StringAssert.Contains("excludes[1]", issue.Message);
            StringAssert.Contains("no effect", issue.Message);
            Assert.That(_validator.Validate(configuration).IsValid, Is.True, "a warning, not an error");
        }

        [TestCase("codex", "chrome")]
        [TestCase("codex", "codexx")]
        [TestCase("codex", @"C:\Tools\")]
        [TestCase("codex", @"C:\**")]
        [TestCase("codex", @"D:\Tools\codex.exe")]
        [TestCase("codex", @"**\chrome.exe")]
        [TestCase("codex", @"**\codex.dll")]
        [TestCase("codex", "cod*")]
        [TestCase(@"C:\Tools\codex.exe", @"D:\Tools\")]
        [TestCase(@"C:\Tools\", "codex")]
        [TestCase(@"C:\Tools\**", "codex")]
        public void AnExclusionThatDoesNotCertainlyMatchTheApplicationIsNotWarned(string application, string exclusion)
        {
            Assert.That(IssuesWithCode(RuleWithExclusion(application, exclusion), "INCLUDE_CHILDREN_APP_EXCLUDED"),
                Is.Empty);
        }

        [Test]
        public void TheExcludedApplicationWarningNeedsAnActiveIncludeChildrenRule()
        {
            Assert.That(IssuesWithCode(RuleWithExclusion("codex", "codex"), "INCLUDE_CHILDREN_APP_EXCLUDED"),
                Has.Exactly(1).Items);

            var flagOff = RuleWithExclusion("codex", "codex");
            flagOff.Proxies[0].IncludeChildren = false;
            Assert.That(IssuesWithCode(flagOff, "INCLUDE_CHILDREN_APP_EXCLUDED"), Is.Empty, "no includeChildren");

            var disabled = RuleWithExclusion("codex", "codex");
            disabled.Proxies[0].Enabled = false;
            Assert.That(IssuesWithCode(disabled, "INCLUDE_CHILDREN_APP_EXCLUDED"), Is.Empty, "rule disabled");

            var catchAllOnly = RuleWithExclusion("", "codex");
            Assert.That(IssuesWithCode(catchAllOnly, "INCLUDE_CHILDREN_APP_EXCLUDED"), Is.Empty, "catch-all only");

            var none = RuleWithExclusion("codex");
            Assert.That(IssuesWithCode(none, "INCLUDE_CHILDREN_APP_EXCLUDED"), Is.Empty, "no exclusions");
        }

        [Test]
        public void EachExcludedEntryOfARuleIsReportedAtItsOwnPosition()
        {
            var configuration = RuleWithExclusion("tool", "other");
            configuration.Proxies[0].AppNames = new List<string> { "", "chrome", "codex", "git" };
            configuration.Excludes = new List<string> { "other", "codex", "it" };
            var issues = IssuesWithCode(configuration, "INCLUDE_CHILDREN_APP_EXCLUDED").ToList();
            Assert.That(issues.Select(issue => issue.Path),
                Is.EqualTo(new[] { "proxies[0].appNames[2]", "proxies[0].appNames[3]" }));
            StringAssert.Contains("excludes[1]", issues[0].Message);
            StringAssert.Contains("excludes[2]", issues[1].Message);
        }

        [Test]
        public void ExcludingConhostDoesNotBreakAChain()
        {
            var configuration = RuleWithExclusion("codex", "conhost", @"C:\Windows\System32\conhost.exe", "host");
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN"), Is.Empty,
                "conhost runs beside the shell, not between the application and its children");

            configuration.Excludes = new List<string> { "openconsole" };
            Assert.That(IssuesWithCode(configuration, "INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN"), Has.Exactly(1).Items,
                "OpenConsole stays until a real Windows Terminal shows it is not above the shell");
        }
}
}
