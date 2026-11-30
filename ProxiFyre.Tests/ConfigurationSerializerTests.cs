using Newtonsoft.Json.Linq;
using NUnit.Framework;
using ProxiFyre.Configuration;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace ProxiFyre.Tests
{
    [TestFixture]
    public sealed class ConfigurationSerializerTests
    {
        private readonly ConfigurationSerializer _serializer = new ConfigurationSerializer();

        [Test]
        public void EveryCurrentPropertyRoundTrips()
        {
            var configuration = new ProxiFyreConfiguration
            {
                LogLevel = "Debug",
                BypassLan = true,
                Excludes = new List<string> { "direct-app", @"C:\Direct Apps\tool.exe" },
                Proxies = new List<ProxyRule>
                {
                    new ProxyRule
                    {
                        AppNames = new List<string> { "browser", @"C:\Apps\Browser.exe" },
                        Socks5ProxyEndpoint = "proxy.example.com:443",
                        Username = "user",
                        Password = "secret",
                        Socks5Transport = "TLS",
                        TlsServerName = "tls.example.com",
                        TlsPinnedSha256 = new string('a', 64),
                        TlsAllowInvalidCertificate = true,
                        SupportedProtocols = new List<string> { "TCP", "UDP" },
                        SupportedAddressFamilies = new List<string> { "IPv4", "IPv6" }
                    }
                }
            };

            var copy = _serializer.Deserialize(_serializer.Serialize(configuration));

            Assert.That(copy.LogLevel, Is.EqualTo("Debug"));
            Assert.That(copy.BypassLan, Is.True);
            CollectionAssert.AreEqual(configuration.Excludes, copy.Excludes);
            var rule = copy.Proxies[0];
            CollectionAssert.AreEqual(configuration.Proxies[0].AppNames, rule.AppNames);
            Assert.That(rule.Socks5ProxyEndpoint, Is.EqualTo("proxy.example.com:443"));
            Assert.That(rule.Username, Is.EqualTo("user"));
            Assert.That(rule.Password, Is.EqualTo("secret"));
            Assert.That(rule.Socks5Transport, Is.EqualTo("TLS"));
            Assert.That(rule.TlsServerName, Is.EqualTo("tls.example.com"));
            Assert.That(rule.TlsPinnedSha256, Is.EqualTo(new string('a', 64)));
            Assert.That(rule.TlsAllowInvalidCertificate, Is.True);
            CollectionAssert.AreEqual(new[] { "TCP", "UDP" }, rule.SupportedProtocols);
            CollectionAssert.AreEqual(new[] { "IPv4", "IPv6" }, rule.SupportedAddressFamilies);
            Assert.That(rule.Enabled, Is.True);
        }

        [Test]
        public void MissingEnabledPropertyDefaultsToTrueAndIsOmittedWhenTrue()
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""appNames"":[""browser""],""socks5ProxyEndpoint"":""127.0.0.1:1080""}]}");

            Assert.That(configuration.Proxies[0].Enabled, Is.True);

            configuration.Proxies[0].Enabled = true;
            var json = JObject.Parse(_serializer.Serialize(configuration));
            Assert.That(json["proxies"][0]["enabled"], Is.Null);

            configuration.Proxies[0].Enabled = false;
            var disabled = _serializer.Deserialize(_serializer.Serialize(configuration));
            Assert.That(disabled.Proxies[0].Enabled, Is.False);
            Assert.That((bool)JObject.Parse(_serializer.Serialize(configuration))["proxies"][0]["enabled"], Is.False);
        }

        [Test]
        public void NullEnabledPropertyMeansEnabled()
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""enabled"":null,""appNames"":[""browser""],""socks5ProxyEndpoint"":""127.0.0.1:1080""}]}");

            Assert.That(configuration.Proxies[0].Enabled, Is.True);
            Assert.That(configuration.Proxies[0].ExtensionData.ContainsKey("enabled"), Is.False);
            Assert.That(JObject.Parse(_serializer.Serialize(configuration))["proxies"][0]["enabled"], Is.Null);
        }

        [TestCase(@"""Enabled"":false,""enabled"":true", @"""Enabled"":false, ""enabled"":true")]
        [TestCase(@"""enabled"":null,""ENABLED"":false", @"""enabled"":null, ""ENABLED"":false")]
        public void EnabledKeysDifferingOnlyInCaseAreIgnoredAndTheRuleStaysEnabled(string flags, string ignored)
        {
            // Earlier releases ignored these keys, so such a configuration must keep loading.
            var json = @"{""proxies"":[{""appNames"":[""a""],""socks5ProxyEndpoint"":""127.0.0.1:1080""},{" + flags +
                       @",""appNames"":[""b""],""socks5ProxyEndpoint"":""127.0.0.1:1081""}]}";

            var configuration = _serializer.Deserialize(json);
            AssertEnabledFlagIgnored(configuration, 1, ignored);
        }

        [TestCase(@"""""")]
        [TestCase(@"""yes""")]
        [TestCase(@"""0""")]
        [TestCase("0")]
        [TestCase("1")]
        [TestCase("1.5")]
        [TestCase("[]")]
        [TestCase("{}")]
        public void NonBooleanEnabledValuesAreIgnoredAndTheRuleStaysEnabled(string value)
        {
            // Earlier releases ignored "enabled", so such a configuration must keep loading.
            var json = @"{""proxies"":[{""appNames"":[""a""],""socks5ProxyEndpoint"":""127.0.0.1:1080""},{""enabled"":" + value +
                       @",""appNames"":[""b""],""socks5ProxyEndpoint"":""127.0.0.1:1081""}]}";

            var configuration = _serializer.Deserialize(json);
            AssertEnabledFlagIgnored(configuration, 1, @"""enabled"":" + value);
        }

        [Test]
        public void IgnoredEnabledFlagStaysOnItsRuleWithProxiesKeysDifferingInCase()
        {
            const string flagged = @"{""enabled"":1,""appNames"":[""flagged""],""socks5ProxyEndpoint"":""127.0.0.1:1080""}";
            const string clean = @"{""appNames"":[""clean""],""socks5ProxyEndpoint"":""127.0.0.1:1081""}";

            // Every "proxies" array is appended to the same list.
            var flaggedFirst = _serializer.Deserialize(
                @"{""proxies"":[" + flagged + @"],""Proxies"":[" + clean + "]}");
            CollectionAssert.AreEqual(new[] { "flagged", "clean" }, flaggedFirst.Proxies.Select(rule => rule.AppNames[0]));
            Assert.That(flaggedFirst.Proxies[0].IgnoredEnabledFlag, Is.EqualTo(@"""enabled"":1"));
            Assert.That(flaggedFirst.Proxies[1].IgnoredEnabledFlag, Is.Null);

            var flaggedSecond = _serializer.Deserialize(
                @"{""proxies"":[" + clean + @"],""Proxies"":[" + flagged + "]}");
            CollectionAssert.AreEqual(new[] { "clean", "flagged" }, flaggedSecond.Proxies.Select(rule => rule.AppNames[0]));
            Assert.That(flaggedSecond.Proxies[0].IgnoredEnabledFlag, Is.Null);
            Assert.That(flaggedSecond.Proxies[1].IgnoredEnabledFlag, Is.EqualTo(@"""enabled"":1"));

            // A null value replaces the list, so the flagged rule before it is gone.
            var reset = _serializer.Deserialize(
                @"{""proxies"":[" + flagged + @"],""Proxies"":null,""PROXIES"":[" + clean + "]}");
            CollectionAssert.AreEqual(new[] { "clean" }, reset.Proxies.Select(rule => rule.AppNames[0]));
            Assert.That(reset.Proxies[0].IgnoredEnabledFlag, Is.Null);
        }

        [Test]
        public void CloneKeepsAnIgnoredEnabledFlagAndLongValuesAreAbbreviated()
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""enabled"":{""note"":""" + new string('x', 500) +
                @"""},""appNames"":[""a""],""socks5ProxyEndpoint"":""127.0.0.1:1080""}]}");
            var rule = configuration.Proxies[0];
            Assert.That(rule.IgnoredEnabledFlag, Is.Not.Null);

            Assert.That(_serializer.CloneRule(rule).IgnoredEnabledFlag, Is.EqualTo(rule.IgnoredEnabledFlag));

            var issue = new ConfigurationValidator().Validate(configuration).Issues
                .Single(item => item.Code == "ENABLED_FLAG_IGNORED");
            Assert.That(issue.Message.Length, Is.LessThan(300));
            StringAssert.Contains("…", issue.Message);
        }

        [Test]
        public void DuplicateIdKeysNameTheRuleByItsPositionAcrossProxiesKeys()
        {
            var exception = Assert.Throws<ConfigurationFormatException>(() => _serializer.Deserialize(
                @"{""proxies"":[{""appNames"":[""a""],""socks5ProxyEndpoint"":""127.0.0.1:1080""}]," +
                @"""Proxies"":[{""id"":""a"",""ID"":""b"",""appNames"":[""b""],""socks5ProxyEndpoint"":""127.0.0.1:1081""}]}"));
            StringAssert.Contains("Proxy rule 2", exception.Message);
        }

        private void AssertEnabledFlagIgnored(ProxiFyreConfiguration configuration, int index, string ignored)
        {
            var rule = configuration.Proxies[index];
            Assert.That(rule.Enabled, Is.True);
            Assert.That(rule.IgnoredEnabledFlag, Is.EqualTo(ignored));
            Assert.That(rule.ExtensionData.Keys, Has.None.EqualTo("enabled").IgnoreCase);
            Assert.That(configuration.Proxies.Where((other, position) => position != index)
                .All(other => other.IgnoredEnabledFlag == null), Is.True);

            var issue = new ConfigurationValidator().Validate(configuration).Issues
                .SingleOrDefault(item => item.Code == "ENABLED_FLAG_IGNORED");
            Assert.That(issue, Is.Not.Null);
            Assert.That(issue.Severity, Is.EqualTo(ValidationSeverity.Warning));
            Assert.That(issue.Path, Is.EqualTo("proxies[" + index + "].enabled"));
            Assert.That(issue.ProxyRuleIndex, Is.EqualTo(index));

            // Not written back: the saved rule is plainly enabled.
            var saved = JObject.Parse(_serializer.Serialize(configuration))["proxies"][index];
            Assert.That(((JObject)saved).Properties().Any(p => string.Equals(p.Name, "enabled",
                System.StringComparison.OrdinalIgnoreCase)), Is.False);
        }

        [TestCase(@"""false""", false)]
        [TestCase(@"""FALSE""", false)]
        [TestCase(@""" true """, true)]
        [TestCase(@"""True""", true)]
        public void BooleanStringEnabledValuesAreAcceptedAndSavedAsBooleans(string value, bool expected)
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""enabled"":" + value + @",""appNames"":[""browser""],""socks5ProxyEndpoint"":""127.0.0.1:1080""}]}");

            Assert.That(configuration.Proxies[0].Enabled, Is.EqualTo(expected));
            var saved = JObject.Parse(_serializer.Serialize(configuration))["proxies"][0]["enabled"];
            if (expected)
                Assert.That(saved, Is.Null);
            else
                Assert.That(saved.Type, Is.EqualTo(JTokenType.Boolean));
        }

        [Test]
        public void EnabledPropertyNameIsMatchedCaseInsensitively()
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""ENABLED"":false,""appNames"":[""browser""],""socks5ProxyEndpoint"":""127.0.0.1:1080""}]}");
            Assert.That(configuration.Proxies[0].Enabled, Is.False);

            var ignored = _serializer.Deserialize(
                @"{""proxies"":[{""Enabled"":""no"",""appNames"":[""browser""],""socks5ProxyEndpoint"":""127.0.0.1:1080""}]}");
            AssertEnabledFlagIgnored(ignored, 0, @"""Enabled"":""no""");
        }

        [Test]
        public void UnknownRootAndRulePropertiesSurviveRoundTrip()
        {
            const string json = @"{
  ""logLevel"": ""Info"",
  ""proxies"": [{
    ""appNames"": [""browser""],
    ""socks5ProxyEndpoint"": ""127.0.0.1:1080"",
    ""futureRule"": { ""enabled"": true, ""values"": [1, 2, 3] }
  }],
  ""excludes"": [],
  ""futureRoot"": { ""mode"": ""new"" }
}";

            var configuration = _serializer.Deserialize(json);
            configuration.LogLevel = "Debug";
            var roundTrip = JObject.Parse(_serializer.Serialize(configuration));

            Assert.That((string)roundTrip["futureRoot"]["mode"], Is.EqualTo("new"));
            Assert.That((bool)roundTrip["proxies"][0]["futureRule"]["enabled"], Is.True);
            Assert.That((int)roundTrip["proxies"][0]["futureRule"]["values"][2], Is.EqualTo(3));
        }

        [Test]
        public void MissingOptionalPropertiesLoadWithBackwardCompatibleDefaults()
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""socks5ProxyEndpoint"":""127.0.0.1:1080""}]}" );

            Assert.That(configuration.LogLevel, Is.EqualTo("Info"));
            Assert.That(configuration.BypassLan, Is.False);
            Assert.That(configuration.Excludes, Is.Empty);
            Assert.That(configuration.Proxies[0].AppNames, Is.Empty);
            Assert.That(configuration.Proxies[0].SupportedProtocols, Is.Null);
            Assert.That(configuration.Proxies[0].SupportedAddressFamilies, Is.Null);
            Assert.That(configuration.Proxies[0].Socks5Transport, Is.Null);
            Assert.That(configuration.Proxies[0].Enabled, Is.True);
        }

        [Test]
        public void MissingProxyPropertyRemainsDistinguishableFromEmptyProxyList()
        {
            var missing = _serializer.Deserialize(@"{""logLevel"":""Info""}");
            var empty = _serializer.Deserialize(@"{""logLevel"":""Info"",""proxies"":[]}");

            Assert.That(missing.Proxies, Is.Null);
            Assert.That(empty.Proxies, Is.Not.Null.And.Empty);
        }

        [Test]
        public void ExplicitCatchAllAndPasswordSurviveUnrelatedEdit()
        {
            var configuration = _serializer.Deserialize(
                @"{""proxies"":[{""appNames"":[""""],""socks5ProxyEndpoint"":""one.example:1080"",""username"":""u"",""password"":""do-not-drop""}],""excludes"":[]}" );

            configuration.Proxies[0].Socks5ProxyEndpoint = "two.example:1080";
            var copy = _serializer.Deserialize(_serializer.Serialize(configuration));

            Assert.That(copy.Proxies[0].AppNames, Is.EqualTo(new[] { string.Empty }));
            Assert.That(copy.Proxies[0].Password, Is.EqualTo("do-not-drop"));
        }

        [Test]
        public void SharedRuleClonePreservesPasswordCatchAllAndUnknownData()
        {
            var source = _serializer.Deserialize(
                @"{""proxies"":[{""appNames"":[""""],""socks5ProxyEndpoint"":""one.example:1080"",""username"":""u"",""password"":""clone-secret"",""futureRule"":{""mode"":""future""}}]}" )
                .Proxies[0];

            var clone = _serializer.CloneRule(source);
            clone.Socks5ProxyEndpoint = "two.example:1080";

            Assert.That(clone, Is.Not.SameAs(source));
            Assert.That(clone.AppNames, Is.EqualTo(new[] { string.Empty }));
            Assert.That(clone.Password, Is.EqualTo("clone-secret"));
            Assert.That((string)clone.ExtensionData["futureRule"]["mode"], Is.EqualTo("future"));
            Assert.That(source.Socks5ProxyEndpoint, Is.EqualTo("one.example:1080"));
        }

        [Test]
        public void SaveAndLoadUseUtf8WithoutLosingUnicode()
        {
            var path = Path.Combine(Path.GetTempPath(), "proxifyre-utf8-" + System.Guid.NewGuid().ToString("N") + ".json");
            try
            {
                var configuration = TestModels.ValidConfiguration();
                configuration.Excludes.Add(@"C:\Приложения\工具.exe");
                configuration.Proxies[0].Password = "пароль-密碼";

                _serializer.Save(path, configuration);
                var bytes = File.ReadAllBytes(path);
                var copy = _serializer.Load(path);

                Assert.That(bytes.Length, Is.GreaterThan(3));
                Assert.That(bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf, Is.False, "UTF-8 output should not gain a BOM.");
                Assert.That(copy.Excludes[0], Is.EqualTo(@"C:\Приложения\工具.exe"));
                Assert.That(copy.Proxies[0].Password, Is.EqualTo("пароль-密碼"));
            }
            finally
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
        }
    }
}
