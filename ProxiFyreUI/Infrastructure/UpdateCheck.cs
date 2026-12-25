using System;
using System.Globalization;
using System.Text.RegularExpressions;

namespace ProxiFyreUI.Infrastructure
{
    /// <summary>
    /// ProxiFyre release versions. Releases are tagged exactly vMAJOR.MINOR.PATCH (the release
    /// workflow enforces it), so anything else in a response or a settings file is not a release
    /// this GUI can offer.
    /// </summary>
    internal static class ReleaseVersion
    {
        internal const string ReleasePagePrefix =
            "https://github.com/wiresock/proxifyre/releases/tag/v";

        // At most nine digits per component always fits an int. Leading zeros are refused because
        // the version is turned back into the tag for the release page address.
        private static readonly Regex Pattern = new Regex(
            @"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\z",
            RegexOptions.CultureInvariant);

        internal static bool TryParseTag(string tag, out Version version)
        {
            version = null;
            return tag != null && tag.StartsWith("v", StringComparison.Ordinal) &&
                   TryParse(tag.Substring(1), out version);
        }

        internal static bool TryParse(string text, out Version version)
        {
            version = text != null && Pattern.IsMatch(text) ? Version.Parse(text) : null;
            return version != null;
        }

        internal static string Format(Version version)
        {
            return Normalize(version).ToString(3);
        }

        /// <summary>
        /// Drops the revision, so that the assembly version 2.12.0.0 equals the release 2.12.0.
        /// </summary>
        internal static Version Normalize(Version version)
        {
            if (version == null)
                throw new ArgumentNullException(nameof(version));
            return new Version(version.Major, version.Minor, Math.Max(version.Build, 0));
        }

        /// <summary>
        /// The release page address is built from the parsed version numbers. An address taken from
        /// the response is never opened.
        /// </summary>
        internal static string GetReleasePageUrl(Version version)
        {
            return ReleasePagePrefix + Format(version);
        }
    }

    /// <summary>
    /// Decides when to check, what to show, and when to notify, from the running version and the
    /// state kept in <see cref="UiSettings"/>. It does no I/O and shows nothing itself.
    /// </summary>
    internal sealed class UpdateCheckPolicy
    {
        internal static readonly TimeSpan CheckInterval = TimeSpan.FromHours(24);

        internal UpdateCheckPolicy(Version currentVersion)
        {
            CurrentVersion = ReleaseVersion.Normalize(currentVersion);
        }

        internal Version CurrentVersion { get; }

        /// <summary>
        /// Whether an automatic check should run now. Only a completed check sets the time, so a
        /// failed one is due again at the next timer tick. A time in the future (the clock was
        /// moved back) does not postpone the check.
        /// </summary>
        internal static bool IsAutomaticCheckDue(UiSettings settings, DateTime utcNow)
        {
            if (!settings.CheckForUpdates)
                return false;
            var last = settings.LastUpdateCheckUtc;
            return last == null || last.Value > utcNow || utcNow - last.Value >= CheckInterval;
        }

        /// <summary>The release newer than this GUI, or null when there is none known.</summary>
        internal Version GetAvailableVersion(UiSettings settings)
        {
            Version latest;
            return ReleaseVersion.TryParse(settings.LatestReleaseVersion, out latest) &&
                   latest > CurrentVersion
                ? latest
                : null;
        }

        internal bool IsAvailableVersionSkipped(UiSettings settings)
        {
            return IsAtMost(GetAvailableVersion(settings), settings.SkippedReleaseVersion);
        }

        /// <summary>
        /// Whether to show the notification for the available release: once per release, and not
        /// for a skipped one.
        /// </summary>
        internal bool ShouldNotify(UiSettings settings)
        {
            return settings.CheckForUpdates && GetAvailableVersion(settings) != null &&
                   !IsAvailableVersionSkipped(settings) &&
                   !IsAtMost(GetAvailableVersion(settings), settings.NotifiedReleaseVersion);
        }

        /// <summary>
        /// The result shown on the Settings tab. A failed automatic check is only noted, because
        /// being offline is ordinary and the check is repeated by itself.
        /// </summary>
        internal string Describe(UiSettings settings, bool lastAutomaticCheckFailed = false)
        {
            // With the daily check turned off, nothing would be repeated.
            if (!lastAutomaticCheckFailed || !settings.CheckForUpdates)
                return DescribeResult(settings);
            const string note = "The last automatic check did not succeed; " +
                                "it is repeated every hour.";
            return settings.LastUpdateCheckUtc == null && GetAvailableVersion(settings) == null
                ? note
                : DescribeResult(settings) + " " + note;
        }

        private string DescribeResult(UiSettings settings)
        {
            var available = GetAvailableVersion(settings);
            if (available != null)
            {
                var text = "Version " + ReleaseVersion.Format(available) + " is available";
                return IsAvailableVersionSkipped(settings)
                    ? text + ", but you chose to skip it."
                    : text + ". You have version " + ReleaseVersion.Format(CurrentVersion) + ".";
            }

            if (settings.LastUpdateCheckUtc == null)
                return "Not checked yet.";
            return "No newer version. Last checked " + settings.LastUpdateCheckUtc.Value.ToLocalTime()
                .ToString("g", CultureInfo.CurrentCulture) + ".";
        }

        // "At most" rather than "equal": when a release is withdrawn, the previous one becomes the
        // latest again, and it must not be announced after the newer one already was.
        private static bool IsAtMost(Version version, string storedVersion)
        {
            Version stored;
            return version != null && ReleaseVersion.TryParse(storedVersion, out stored) &&
                   version <= stored;
        }
    }
}
