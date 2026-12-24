using NUnit.Framework;
using ProxiFyreUI.Infrastructure;
using System;
using System.IO;

namespace ProxiFyre.Tests
{
    [TestFixture]
    public sealed class UiSettingsStoreTests
    {
        private string _directory;
        private string _path;

        [SetUp]
        public void SetUp()
        {
            _directory = Path.Combine(Path.GetTempPath(), "proxifyre-ui-settings-" +
                Guid.NewGuid().ToString("N"));
            _path = Path.Combine(_directory, "ui-settings.json");
        }

        [TearDown]
        public void TearDown()
        {
            if (Directory.Exists(_directory))
                Directory.Delete(_directory, true);
        }

        [Test]
        public void FrameworkJsonRoundTripUsesGuiOnlyPropertyNames()
        {
            var store = new UiSettingsStore(_path);
            store.Save(new UiSettings
            {
                SelectedEnginePath = @"C:\Program Files\ProxiFyre\ProxiFyre.exe",
                MinimizeToTray = false,
                FollowLogs = false,
                ThemeMode = UiThemeMode.Dark
            });

            var loaded = store.Load();
            var json = File.ReadAllText(_path);

            Assert.Multiple(() =>
            {
                Assert.That(loaded.SelectedEnginePath,
                    Is.EqualTo(@"C:\Program Files\ProxiFyre\ProxiFyre.exe"));
                Assert.That(loaded.MinimizeToTray, Is.False);
                Assert.That(loaded.FollowLogs, Is.False);
                Assert.That(loaded.ThemeMode, Is.EqualTo(UiThemeMode.Dark));
                Assert.That(json, Does.Contain("\"selectedEnginePath\""));
                Assert.That(json, Does.Contain("\"minimizeToTray\""));
                Assert.That(json, Does.Contain("\"followLogs\""));
                Assert.That(json, Does.Contain("\"theme\""));
                Assert.That(json, Does.Contain("\"dark\""));
                Assert.That(json, Does.Not.Contain("password"));
            });
        }

        [Test]
        public void ThemeDefaultsToFollowingSystemAndRoundTrips()
        {
            var store = new UiSettingsStore(_path);

            // A settings file without a theme key keeps the system-following default.
            Assert.That(store.Load().ThemeMode, Is.EqualTo(UiThemeMode.System));

            foreach (var mode in new[] { UiThemeMode.System, UiThemeMode.Light, UiThemeMode.Dark })
            {
                store.Save(new UiSettings { ThemeMode = mode });
                Assert.That(store.Load().ThemeMode, Is.EqualTo(mode));
            }
        }

        [Test]
        public void UnknownThemeValueFailsClosedToSystem()
        {
            Directory.CreateDirectory(_directory);
            File.WriteAllText(_path, "{\"theme\": \"neon\"}");

            Assert.That(new UiSettingsStore(_path).Load().ThemeMode,
                Is.EqualTo(UiThemeMode.System));
        }

        [TestCase("7")]
        [TestCase("-1")]
        [TestCase("light,dark")]
        public void UndefinedThemeValueFailsClosedToSystem(string stored)
        {
            // Enum.TryParse accepts these, but they yield values that are not a theme mode;
            // an undefined value would break the theme selector at startup.
            Directory.CreateDirectory(_directory);
            File.WriteAllText(_path, "{\"theme\": \"" + stored + "\"}");

            Assert.That(new UiSettingsStore(_path).Load().ThemeMode,
                Is.EqualTo(UiThemeMode.System));
        }

        [Test]
        public void MalformedSettingsFailClosedToDefaults()
        {
            Directory.CreateDirectory(_directory);
            File.WriteAllText(_path, "{not valid json");

            var loaded = new UiSettingsStore(_path).Load();

            Assert.That(loaded.SelectedEnginePath, Is.Null);
            Assert.That(loaded.MinimizeToTray, Is.True);
            Assert.That(loaded.FollowLogs, Is.True);
            Assert.That(loaded.ThemeMode, Is.EqualTo(UiThemeMode.System));
        }
    }
}
