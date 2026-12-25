using ProxiFyre.Configuration;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace ProxiFyreUI.Infrastructure
{
    public sealed class UiSettings
    {
        public string SelectedEnginePath { get; set; }

        public bool MinimizeToTray { get; set; } = true;

        public bool FollowLogs { get; set; } = true;

        /// <summary>Light/dark appearance; System follows the Windows setting.</summary>
        public UiThemeMode ThemeMode { get; set; } = UiThemeMode.System;

        /// <summary>Whether the GUI asks GitHub for the latest release once a day.</summary>
        public bool CheckForUpdates { get; set; } = true;

        /// <summary>When the latest release was last determined, in UTC.</summary>
        public DateTime? LastUpdateCheckUtc { get; set; }

        /// <summary>
        /// The latest release found by the last check. This and the two versions below are kept as
        /// stored; <see cref="UpdateCheckPolicy"/> ignores a value that is not a release version.
        /// </summary>
        public string LatestReleaseVersion { get; set; }

        /// <summary>The newest release a notification was already shown for.</summary>
        public string NotifiedReleaseVersion { get; set; }

        /// <summary>The release the user chose to skip.</summary>
        public string SkippedReleaseVersion { get; set; }
    }

    public sealed class UiSettingsStore
    {
        private readonly string _path;

        public UiSettingsStore(string path = null)
        {
            _path = path ?? ProxiFyrePaths.GetUiSettingsPath();
        }

        public string Path => _path;

        public UiSettings Load()
        {
            try
            {
                if (!File.Exists(_path))
                    return new UiSettings();

                var json = File.ReadAllText(_path, Encoding.UTF8);
                var values = new JavaScriptSerializer()
                    .Deserialize<Dictionary<string, object>>(json);
                if (values == null)
                    return new UiSettings();

                var settings = new UiSettings();
                object value;
                if (values.TryGetValue("selectedEnginePath", out value))
                    settings.SelectedEnginePath = value as string;
                if (values.TryGetValue("minimizeToTray", out value) && value is bool)
                    settings.MinimizeToTray = (bool)value;
                if (values.TryGetValue("followLogs", out value) && value is bool)
                    settings.FollowLogs = (bool)value;
                if (values.TryGetValue("theme", out value) && value is string theme)
                {
                    UiThemeMode mode;
                    // An unknown value fails closed to following the system, like every other
                    // malformed setting. Enum.TryParse also accepts numbers and comma-separated
                    // names ("7", "light,dark"), which yield values that are not a theme mode,
                    // so the result must additionally be a defined member.
                    if (Enum.TryParse<UiThemeMode>(theme, true, out mode) &&
                        Enum.IsDefined(typeof(UiThemeMode), mode))
                        settings.ThemeMode = mode;
                }
                if (values.TryGetValue("checkForUpdates", out value) && value is bool)
                    settings.CheckForUpdates = (bool)value;
                if (values.TryGetValue("lastUpdateCheckUtc", out value))
                    settings.LastUpdateCheckUtc = ParseUtc(value as string);
                if (values.TryGetValue("latestReleaseVersion", out value))
                    settings.LatestReleaseVersion = value as string;
                if (values.TryGetValue("notifiedReleaseVersion", out value))
                    settings.NotifiedReleaseVersion = value as string;
                if (values.TryGetValue("skippedReleaseVersion", out value))
                    settings.SkippedReleaseVersion = value as string;
                return settings;
            }
            catch (IOException)
            {
                return new UiSettings();
            }
            catch (UnauthorizedAccessException)
            {
                return new UiSettings();
            }
            catch (ArgumentException)
            {
                return new UiSettings();
            }
            catch (InvalidOperationException)
            {
                return new UiSettings();
            }
        }

        private static DateTime? ParseUtc(string text)
        {
            DateTime time;
            return DateTime.TryParseExact(text, "O", CultureInfo.InvariantCulture,
                       DateTimeStyles.RoundtripKind, out time) && time.Kind == DateTimeKind.Utc
                ? time
                : (DateTime?)null;
        }

        public void Save(UiSettings settings)
        {
            if (settings == null)
                throw new ArgumentNullException(nameof(settings));

            var directory = System.IO.Path.GetDirectoryName(_path);
            if (string.IsNullOrWhiteSpace(directory))
                throw new InvalidOperationException("The UI settings path has no parent directory.");

            Directory.CreateDirectory(directory);
            var temporaryPath = _path + ".tmp";
            var json = new JavaScriptSerializer().Serialize(new Dictionary<string, object>
            {
                { "selectedEnginePath", settings.SelectedEnginePath },
                { "minimizeToTray", settings.MinimizeToTray },
                { "followLogs", settings.FollowLogs },
                { "theme", settings.ThemeMode.ToString().ToLowerInvariant() },
                { "checkForUpdates", settings.CheckForUpdates },
                { "lastUpdateCheckUtc", settings.LastUpdateCheckUtc?.ToUniversalTime()
                    .ToString("O", CultureInfo.InvariantCulture) },
                { "latestReleaseVersion", settings.LatestReleaseVersion },
                { "notifiedReleaseVersion", settings.NotifiedReleaseVersion },
                { "skippedReleaseVersion", settings.SkippedReleaseVersion }
            });

            try
            {
                using (var stream = new FileStream(temporaryPath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
                {
                    writer.Write(json);
                    writer.Flush();
                    stream.Flush(true);
                }

                if (File.Exists(_path))
                {
                    try
                    {
                        File.Replace(temporaryPath, _path, null, true);
                    }
                    catch (PlatformNotSupportedException)
                    {
                        File.Delete(_path);
                        File.Move(temporaryPath, _path);
                    }
                }
                else
                {
                    File.Move(temporaryPath, _path);
                }
            }
            finally
            {
                if (File.Exists(temporaryPath))
                {
                    try { File.Delete(temporaryPath); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }
    }
}
