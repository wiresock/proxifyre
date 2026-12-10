using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using System;
using System.Collections.Generic;
using System.ComponentModel;

namespace ProxiFyre.Configuration
{
    /// <summary>
    /// The complete engine configuration stored in app-config.json.
    /// </summary>
    public sealed class ProxiFyreConfiguration
    {
        public ProxiFyreConfiguration()
        {
            LogLevel = "Info";
            Proxies = new List<ProxyRule>();
            Excludes = new List<string>();
            ExtensionData = new Dictionary<string, JToken>(StringComparer.Ordinal);
        }

        [JsonProperty("logLevel")]
        public string LogLevel { get; set; }

        [JsonProperty("bypassLan")]
        public bool BypassLan { get; set; }

        [JsonProperty("proxies")]
        public List<ProxyRule> Proxies { get; set; }

        [JsonProperty("excludes")]
        public List<string> Excludes { get; set; }

        /// <summary>
        /// Global DNS routing. Omitted (null) means Direct, which keeps configurations written
        /// before DNS routing existed unchanged when they are loaded and saved again.
        /// </summary>
        [JsonProperty("dns", NullValueHandling = NullValueHandling.Ignore)]
        public DnsSettings Dns { get; set; }

        [JsonExtensionData]
        public IDictionary<string, JToken> ExtensionData { get; set; }

        /// <summary>
        /// Creates the blank model used when neither a live nor a sample file exists.
        /// </summary>
        public static ProxiFyreConfiguration CreateBlank()
        {
            return new ProxiFyreConfiguration();
        }
    }

    /// <summary>
    /// One ordered application-to-proxy routing rule.
    /// </summary>
    public sealed class ProxyRule
    {
        public ProxyRule()
        {
            AppNames = new List<string>();
            ExtensionData = new Dictionary<string, JToken>(StringComparer.Ordinal);
            Enabled = true;
        }

        /// <summary>
        /// Optional stable identifier used to reference this rule's SOCKS5 proxy from other
        /// settings (for example <see cref="DnsSettings.ProxyId"/>). Unlike the rule position it
        /// survives reordering. Compared case-insensitively.
        /// </summary>
        [JsonProperty("id", NullValueHandling = NullValueHandling.Ignore, Order = -2)]
        public string Id { get; set; }

        /// <summary>
        /// When false, the engine skips this rule at startup and leaves it in the configuration
        /// so it can be turned back on later. Omitted or missing means true, so existing
        /// configurations keep their current behavior. Like the other properties without an
        /// explicit Order, it is written in declaration order, after "id".
        /// </summary>
        [JsonProperty("enabled", DefaultValueHandling = DefaultValueHandling.IgnoreAndPopulate)]
        [DefaultValue(true)]
        public bool Enabled { get; set; }

        /// <summary>
        /// The JSON text of an "enabled" flag that could not be read as one true or false value
        /// (for example <c>"enabled":1</c>, or two keys differing only in case), or null. Such a
        /// flag is ignored, so <see cref="Enabled"/> stays true as in releases before the flag
        /// existed; the validator reports it, and it is not written back when saving.
        /// </summary>
        [JsonIgnore]
        public string IgnoredEnabledFlag { get; set; }

        [JsonProperty("appNames")]
        public List<string> AppNames { get; set; }

        /// <summary>
        /// When true, the descendants (up to 256 process levels) of every process this rule routes
        /// directly (this rule is the first one with a matching entry other than the catch-all) are
        /// routed through the same proxy, including executables outside the application's folder,
        /// unless a rule matches the descendant itself, an exclusion matches it or a process
        /// between it and the application (an excluded ancestor cuts the chain), or a nearer ancestor
        /// is routed by another includeChildren rule: the nearest such ancestor decides. A process
        /// that an earlier rule routes does not pass its children to this rule. Inheritance follows
        /// process instances, not names. Written only when true; omitted, null, or false means off,
        /// so existing configurations are unchanged.
        /// </summary>
        [JsonProperty("includeChildren", DefaultValueHandling = DefaultValueHandling.IgnoreAndPopulate)]
        [DefaultValue(false)]
        public bool IncludeChildren { get; set; }

        /// <summary>
        /// The JSON text of an "includeChildren" flag that could not be read as one true or false
        /// value, or null. Such a flag is ignored, so <see cref="IncludeChildren"/> stays false
        /// (no extra traffic is proxied); the validator reports it, and it is not written back.
        /// </summary>
        [JsonIgnore]
        public string IgnoredIncludeChildrenFlag { get; set; }

        [JsonProperty("socks5ProxyEndpoint", NullValueHandling = NullValueHandling.Ignore)]
        public string Socks5ProxyEndpoint { get; set; }

        [JsonProperty("username", NullValueHandling = NullValueHandling.Ignore)]
        public string Username { get; set; }

        [JsonProperty("password", NullValueHandling = NullValueHandling.Ignore)]
        public string Password { get; set; }

        [JsonProperty("socks5Transport", NullValueHandling = NullValueHandling.Ignore)]
        public string Socks5Transport { get; set; }

        [JsonProperty("tlsServerName", NullValueHandling = NullValueHandling.Ignore)]
        public string TlsServerName { get; set; }

        [JsonProperty("tlsPinnedSha256", NullValueHandling = NullValueHandling.Ignore)]
        public string TlsPinnedSha256 { get; set; }

        [JsonProperty("tlsAllowInvalidCertificate")]
        public bool TlsAllowInvalidCertificate { get; set; }

        [JsonProperty("supportedProtocols", NullValueHandling = NullValueHandling.Ignore)]
        public List<string> SupportedProtocols { get; set; }

        [JsonProperty("supportedAddressFamilies", NullValueHandling = NullValueHandling.Ignore)]
        public List<string> SupportedAddressFamilies { get; set; }

        [JsonExtensionData]
        public IDictionary<string, JToken> ExtensionData { get; set; }

        /// <summary>
        /// Gets the explicitly configured TLS name, or the endpoint host when it is omitted.
        /// </summary>
        [JsonIgnore]
        public string EffectiveTlsServerName
        {
            get
            {
                return string.IsNullOrWhiteSpace(TlsServerName)
                    ? EndpointParser.ExtractHost(Socks5ProxyEndpoint)
                    : TlsServerName.Trim();
            }
        }
    }

    /// <summary>
    /// Global DNS routing for conventional DNS (UDP and TCP port 53).
    /// </summary>
    public sealed class DnsSettings
    {
        public DnsSettings()
        {
            ExtensionData = new Dictionary<string, JToken>(StringComparer.Ordinal);
        }

        /// <summary>
        /// "Direct" (default when omitted) or "Proxy".
        /// </summary>
        [JsonProperty("mode", NullValueHandling = NullValueHandling.Ignore)]
        public string Mode { get; set; }

        /// <summary>
        /// The <see cref="ProxyRule.Id"/> of the rule whose SOCKS5 proxy carries DNS in Proxy mode.
        /// </summary>
        [JsonProperty("proxyId")]
        public string ProxyId { get; set; }

        /// <summary>
        /// Optional IPv4 or IPv6 literal, with an optional port, of the DNS server the SOCKS5
        /// proxy should query instead of the server the application addressed.
        /// </summary>
        [JsonProperty("serverOverride")]
        public string ServerOverride { get; set; }

        [JsonExtensionData]
        public IDictionary<string, JToken> ExtensionData { get; set; }
    }
}
