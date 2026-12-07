using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace ProxiFyre.Configuration
{
    public sealed class ConfigurationFormatException : FormatException
    {
        public ConfigurationFormatException(string message, Exception innerException = null)
            : base(message, innerException)
        {
        }
    }

    public interface IConfigurationSerializer
    {
        string Serialize(ProxiFyreConfiguration configuration);

        ProxiFyreConfiguration Deserialize(string json);
    }

    /// <summary>
    /// Serializes the stable JSON schema while retaining extension data from newer engines.
    /// </summary>
    public sealed class ConfigurationSerializer : IConfigurationSerializer
    {
        private static readonly UTF8Encoding Utf8WithoutBom = new UTF8Encoding(false, true);
        private readonly JsonSerializerSettings _settings;

        public ConfigurationSerializer()
        {
            _settings = new JsonSerializerSettings
            {
                Formatting = Formatting.Indented,
                MissingMemberHandling = MissingMemberHandling.Ignore,
                DateParseHandling = DateParseHandling.None,
                Culture = System.Globalization.CultureInfo.InvariantCulture
            };
        }

        public string Serialize(ProxiFyreConfiguration configuration)
        {
            if (configuration == null)
                throw new ArgumentNullException(nameof(configuration));

            return JsonConvert.SerializeObject(configuration, _settings);
        }

        public ProxiFyreConfiguration Deserialize(string json)
        {
            if (json == null)
                throw new ArgumentNullException(nameof(json));

            JObject root;
            try
            {
                // JObject.Parse would turn ISO date-time strings (a password, for example) into
                // dates and re-format them; the settings' DateParseHandling does not apply to it.
                using (var reader = new JsonTextReader(new StringReader(json)) { DateParseHandling = DateParseHandling.None })
                {
                    root = JObject.Load(reader);
                    // Like JObject.Parse: only comments may follow the object.
                    while (reader.Read())
                    {
                    }
                }
            }
            catch (JsonException ex)
            {
                throw new ConfigurationFormatException(
                    "The configuration is not a valid JSON object.", ex);
            }

            var ignoredFlags = PrepareKeysEarlierReleasesIgnored(root);

            ProxiFyreConfiguration configuration;
            try
            {
                configuration = root.ToObject<ProxiFyreConfiguration>(JsonSerializer.Create(_settings));
            }
            catch (JsonException ex)
            {
                throw new ConfigurationFormatException(
                    "The configuration contains an invalid property value.", ex);
            }
            if (configuration == null)
                throw new ConfigurationFormatException("The configuration contains no settings.");

            // A constructor-created empty list is useful to GUI callers, but the validator must
            // still distinguish an omitted required proxies property from an explicit empty one.
            if (!root.Properties().Any(p => string.Equals(p.Name, "proxies", StringComparison.OrdinalIgnoreCase)))
                configuration.Proxies = null;

            if (configuration.Excludes == null)
                configuration.Excludes = new System.Collections.Generic.List<string>();
            if (configuration.ExtensionData == null)
                configuration.ExtensionData = new System.Collections.Generic.Dictionary<string, JToken>(StringComparer.Ordinal);

            foreach (var ignored in ignoredFlags.Enabled)
            {
                if (configuration.Proxies != null && ignored.Key < configuration.Proxies.Count &&
                    configuration.Proxies[ignored.Key] != null)
                {
                    configuration.Proxies[ignored.Key].IgnoredEnabledFlag = ignored.Value;
                }
            }
            foreach (var ignored in ignoredFlags.IncludeChildren)
            {
                if (configuration.Proxies != null && ignored.Key < configuration.Proxies.Count &&
                    configuration.Proxies[ignored.Key] != null)
                {
                    configuration.Proxies[ignored.Key].IgnoredIncludeChildrenFlag = ignored.Value;
                }
            }

            return configuration;
        }

        /// <summary>
        /// Earlier releases kept a rule "id" and a top-level "dns" property as unknown data and
        /// ignored them. A rule id that is an object or array is turned into its JSON text, which
        /// the validator then reports as an invalid id (a warning unless DNS uses it), so such a
        /// configuration still loads. A "dns" value that is not an object, or a DNS setting that
        /// is an object or array, is a configuration error that names the property. So are two
        /// "id" (or "dns") keys that differ only in case: earlier releases kept both, and reading
        /// one would silently discard the other. A rule's "enabled" flag that is not a single
        /// boolean (or "true"/"false") is removed so the rule stays enabled, as earlier releases
        /// ran it; see PrepareBooleanFlag. An "includeChildren" flag is prepared the same way and
        /// stays off when ignored. Returns those flags' JSON text by rule index.
        /// </summary>
        private static IgnoredRuleFlags PrepareKeysEarlierReleasesIgnored(JObject root)
        {
            var ignoredFlags = new IgnoredRuleFlags();
            var ignoredEnabledFlags = ignoredFlags.Enabled;
            var ignoredIncludeChildrenFlags = ignoredFlags.IncludeChildren;
            RejectCaseVariants(root, "dns", "The configuration");
            // Ignored flags are keyed by the rule's position in the deserialized Proxies list.
            // With several "proxies" keys differing only in case, Json.NET binds all of them,
            // appending each array to the list the constructor created; a null value replaces
            // the list, so the next array starts a new one. Track positions the same way.
            var offset = 0;
            foreach (var proxies in PropertiesNamed(root, "proxies"))
            {
                if (proxies.Value.Type == JTokenType.Null)
                {
                    ignoredEnabledFlags.Clear();
                    ignoredIncludeChildrenFlags.Clear();
                    offset = 0;
                    continue;
                }
                var rules = proxies.Value as JArray;
                if (rules == null)
                    continue;
                var arrayOffset = offset;
                offset += rules.Count;
                for (var index = 0; index < rules.Count; index++)
                {
                    var rule = rules[index] as JObject;
                    if (rule == null)
                        continue;
                    RejectCaseVariants(rule, "id", "Proxy rule " + (arrayOffset + index + 1));
                    foreach (var id in PropertiesNamed(rule, "id"))
                    {
                        if (id.Value.Type == JTokenType.Object || id.Value.Type == JTokenType.Array)
                            id.Value = new JValue(id.Value.ToString(Formatting.None));
                    }

                    var ignored = PrepareBooleanFlag(PropertiesNamed(rule, "enabled"));
                    if (ignored != null)
                        ignoredEnabledFlags[arrayOffset + index] = ignored;

                    ignored = PrepareBooleanFlag(PropertiesNamed(rule, "includeChildren"));
                    if (ignored != null)
                        ignoredIncludeChildrenFlags[arrayOffset + index] = ignored;
                }
            }

            foreach (var dns in PropertiesNamed(root, "dns"))
            {
                if (dns.Value.Type == JTokenType.Null)
                    continue;
                var settings = dns.Value as JObject;
                if (settings == null)
                {
                    throw new ConfigurationFormatException(
                        "The '" + dns.Name + "' property must be an object such as " +
                        "{ \"mode\": \"Proxy\", \"proxyId\": \"office\" }, or be removed to keep DNS Direct.");
                }

                foreach (var setting in settings.Properties())
                {
                    var known = new[] { "mode", "proxyId", "serverOverride" }.FirstOrDefault(
                        name => string.Equals(name, setting.Name, StringComparison.OrdinalIgnoreCase));
                    if (known != null && (setting.Value.Type == JTokenType.Object || setting.Value.Type == JTokenType.Array))
                    {
                        throw new ConfigurationFormatException(
                            "The '" + dns.Name + "." + setting.Name + "' property must be a string.");
                    }
                }
            }

            return ignoredFlags;
        }

        /// <summary>Rule flags ignored at load, as JSON text by rule index.</summary>
        private sealed class IgnoredRuleFlags
        {
            public readonly Dictionary<int, string> Enabled = new Dictionary<int, string>();
            public readonly Dictionary<int, string> IncludeChildren = new Dictionary<int, string>();
        }

        /// <summary>
        /// A rule's boolean flag ("enabled" or "includeChildren"). An explicit null means the same
        /// as an omitted flag: the default (the rule is enabled; children are not included). The strings
        /// "true" and "false" (any letter case, surrounding white space ignored) are accepted and
        /// stored as booleans, as for the other boolean settings. Any other value, such as a
        /// number or "yes", is not coerced, so a typo cannot silently disable a rule. Neither is
        /// more than one key differing only in case, since reading one would discard the other.
        /// Such flags are removed, which leaves the rule enabled as earlier releases ran it, and
        /// their JSON text is returned so the validator can report them (ENABLED_FLAG_IGNORED);
        /// a configuration that loaded before keeps loading. Returns null when nothing was ignored.
        /// </summary>
        private static string PrepareBooleanFlag(JProperty[] variants)
        {
            if (variants.Length == 1)
            {
                var enabled = variants[0];
                switch (enabled.Value.Type)
                {
                    case JTokenType.Null:
                        enabled.Remove();
                        return null;
                    case JTokenType.Boolean:
                        return null;
                    case JTokenType.String:
                        bool parsed;
                        if (bool.TryParse((string)enabled.Value, out parsed))
                        {
                            enabled.Value = new JValue(parsed);
                            return null;
                        }
                        break;
                }
            }

            if (variants.Length == 0)
                return null;

            var text = string.Join(", ", variants.Select(property => property.ToString(Formatting.None)));
            foreach (var property in variants)
                property.Remove();
            return text;
        }

        private static void RejectCaseVariants(JObject parent, string name, string owner)
        {
            var variants = PropertiesNamed(parent, name);
            if (variants.Length > 1)
            {
                throw new ConfigurationFormatException(
                    owner + " has more than one '" + name + "' property (" +
                    string.Join(", ", variants.Select(p => "'" + p.Name + "'")) +
                    "); names differ only in case. Keep one of them.");
            }
        }

        private static JProperty[] PropertiesNamed(JObject parent, string name)
        {
            return parent.Properties()
                .Where(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
                .ToArray();
        }

        /// <summary>
        /// Creates a lossless editable copy, including credentials and unknown extension fields.
        /// Keeping this operation here prevents UI projects from taking a direct JSON dependency.
        /// </summary>
        public ProxyRule CloneRule(ProxyRule rule)
        {
            if (rule == null)
                throw new ArgumentNullException(nameof(rule));

            try
            {
                var json = JsonConvert.SerializeObject(rule, _settings);
                var clone = JsonConvert.DeserializeObject<ProxyRule>(json, _settings);
                if (clone == null)
                    throw new ConfigurationFormatException("The proxy rule could not be cloned.");
                // Not serialized, so copied by hand: the copy must keep reporting the flag the
                // file had until someone actually sets Enabled.
                clone.IgnoredEnabledFlag = rule.IgnoredEnabledFlag;
                clone.IgnoredIncludeChildrenFlag = rule.IgnoredIncludeChildrenFlag;
                return clone;
            }
            catch (JsonException ex)
            {
                throw new ConfigurationFormatException("The proxy rule could not be cloned.", ex);
            }
        }

        public ProxiFyreConfiguration Load(string filePath)
        {
            if (filePath == null)
                throw new ArgumentNullException(nameof(filePath));

            using (var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var reader = new StreamReader(stream, Utf8WithoutBom, true))
                return Deserialize(reader.ReadToEnd());
        }

        public void Save(string filePath, ProxiFyreConfiguration configuration)
        {
            if (filePath == null)
                throw new ArgumentNullException(nameof(filePath));

            var json = Serialize(configuration);
            using (var stream = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(stream, Utf8WithoutBom))
            {
                writer.Write(json);
                writer.Flush();
                stream.Flush(true);
            }
        }

        internal static string DecodeUtf8(byte[] bytes)
        {
            if (bytes == null)
                throw new ArgumentNullException(nameof(bytes));

            var offset = bytes.Length >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf
                ? 3
                : 0;
            return Utf8WithoutBom.GetString(bytes, offset, bytes.Length - offset);
        }
    }
}
