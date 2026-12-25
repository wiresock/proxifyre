using Microsoft.Win32;
using NUnit.Framework;
using ProxiFyreUI.Infrastructure;
using System;
using System.Drawing;

namespace ProxiFyre.Tests
{
    [TestFixture]
    public sealed class UiThemeTests
    {
        [Test]
        public void ExplicitModesResolveToTheRequestedPalette()
        {
            Assert.That(UiTheme.Resolve(UiThemeMode.Light).IsDark, Is.False);
            Assert.That(UiTheme.Resolve(UiThemeMode.Dark).IsDark, Is.True);
            Assert.That(ReferenceEquals(UiTheme.Resolve(UiThemeMode.Light), UiTheme.Light), Is.True);
            Assert.That(ReferenceEquals(UiTheme.Resolve(UiThemeMode.Dark), UiTheme.Dark), Is.True);
        }

        [Test]
        public void MissingAppsModeSettingMeansLight()
        {
            Assert.That(UiTheme.ReadUsesDarkTheme(null), Is.False);
        }

        [Test]
        public void DesktopUserHiveIsFoundByTheNamesRecordedAtSignIn()
        {
            var root = @"Software\ProxiFyre.Tests." + Guid.NewGuid().ToString("N");
            try
            {
                using (var users = Registry.CurrentUser.CreateSubKey(root))
                {
                    AddHive(users, "S-1-5-21-1-1001", "alice", "DESKTOP");
                    AddHive(users, "S-1-5-21-1-1002", "bob", "DESKTOP");
                    AddHive(users, "S-1-5-21-2-500", "bob", "CORP");
                    using (users.CreateSubKey("S-1-5-21-1-1001_Classes"))
                    using (users.CreateSubKey(".DEFAULT"))
                    {
                    }

                    Assert.That(UiTheme.FindUserHive(users, "Alice", "desktop"), Is.EqualTo("S-1-5-21-1-1001"));
                    Assert.That(UiTheme.FindUserHive(users, "bob", "CORP"), Is.EqualTo("S-1-5-21-2-500"));
                    // A unique user name is enough when the domain is recorded differently.
                    Assert.That(UiTheme.FindUserHive(users, "alice", "MicrosoftAccount"), Is.EqualTo("S-1-5-21-1-1001"));
                    // An ambiguous or unknown user is not guessed.
                    Assert.That(UiTheme.FindUserHive(users, "bob", "ELSEWHERE"), Is.Null);
                    Assert.That(UiTheme.FindUserHive(users, "carol", "DESKTOP"), Is.Null);
                }
            }
            finally
            {
                Registry.CurrentUser.DeleteSubKeyTree(root, false);
            }
        }

        private static void AddHive(RegistryKey users, string sid, string user, string domain)
        {
            using (var environment = users.CreateSubKey(sid + @"\Volatile Environment"))
            {
                environment.SetValue("USERNAME", user);
                environment.SetValue("USERDOMAIN", domain);
            }
        }

        [Test]
        public void TheDesktopUserLookupWorksOrReportsNothing()
        {
            // Exercises the session query the System mode uses to find the desktop user.
            Assert.DoesNotThrow(() => UiTheme.QuerySessionString(UiTheme.WtsUserName));
            Assert.DoesNotThrow(() => UiTheme.QuerySessionString(UiTheme.WtsDomainName));
            Assert.DoesNotThrow(() => UiTheme.GetSystemUsesDarkTheme());
        }

        [Test]
        public void SystemModeFollowsTheAppsModeUnlessHighContrastIsActive()
        {
            const int build = UiTheme.FirstBuildWithDarkWindowFrame;
            Assert.That(UiTheme.Resolve(UiThemeMode.System, false, () => true, build).IsDark, Is.True);
            Assert.That(UiTheme.Resolve(UiThemeMode.System, false, () => false, build).IsDark, Is.False);

            // The light palette is system colors and stock controls, so it follows a
            // high-contrast scheme; the dark palette's fixed colors would override it.
            Assert.That(UiTheme.Resolve(UiThemeMode.System, true, () => true, build).IsDark, Is.False);

            // Explicit choices are honored either way.
            Assert.That(UiTheme.Resolve(UiThemeMode.Dark, true, () => false, build).IsDark, Is.True);
            Assert.That(UiTheme.Resolve(UiThemeMode.Light, false, () => true, build).IsDark, Is.False);
        }

        [Test]
        public void SystemModeStaysLightWhereTheWindowFrameCannotBeDark()
        {
            // Windows 10 versions 1607 to 1803 already have the apps mode setting, but their
            // title bar stays light, so System must not turn the client area dark there.
            const int firstDarkFrame = UiTheme.FirstBuildWithDarkWindowFrame;
            Assert.That(UiTheme.Resolve(UiThemeMode.System, false, () => true, firstDarkFrame - 1).IsDark, Is.False);
            Assert.That(UiTheme.Resolve(UiThemeMode.System, false, () => true, 14393).IsDark, Is.False);
            // An unreadable build number (0) is treated like an old build.
            Assert.That(UiTheme.Resolve(UiThemeMode.System, false, () => true, 0).IsDark, Is.False);
            Assert.That(UiTheme.Resolve(UiThemeMode.System, false, () => true, 22631).IsDark, Is.True);

            // Asking this application for the dark palette is still honored there.
            Assert.That(UiTheme.Resolve(UiThemeMode.Dark, false, () => false, 7601).IsDark, Is.True);
        }

        [Test]
        public void WindowsBuildNumberIsRead()
        {
            // Windows 7 (the oldest supported system) is build 7600; a failed read is 0.
            Assert.That(UiTheme.GetWindowsBuildNumber(), Is.GreaterThanOrEqualTo(7600));
        }

        [Test]
        public void LightPaletteMatchesTheStockAppearance()
        {
            // The light palette must reproduce the colors the UI used before theming existed,
            // so switching back to light restores the original look.
            Assert.Multiple(() =>
            {
                Assert.That(UiTheme.Light.Success, Is.EqualTo(Color.DarkGreen));
                Assert.That(UiTheme.Light.Error, Is.EqualTo(Color.DarkRed));
                Assert.That(UiTheme.Light.Warning, Is.EqualTo(Color.DarkGoldenrod));
                Assert.That(UiTheme.Light.WarningBackground, Is.EqualTo(Color.FromArgb(255, 249, 222)));
                Assert.That(UiTheme.Light.SubtleText, Is.EqualTo(SystemColors.GrayText));
                Assert.That(UiTheme.Light.Text, Is.EqualTo(SystemColors.ControlText));
                Assert.That(UiTheme.Light.Surface, Is.EqualTo(SystemColors.Window));
                Assert.That(UiTheme.Light.Background, Is.EqualTo(SystemColors.Control));
            });
        }

        [Test]
        public void DarkPaletteKeepsTextReadableOnItsBackgrounds()
        {
            var theme = UiTheme.Dark;
            Assert.That(theme.IsDark, Is.True);
            // Foreground must be lighter than the backgrounds it is drawn on.
            Assert.That(Luminance(theme.Text), Is.GreaterThan(Luminance(theme.Background)));
            Assert.That(Luminance(theme.Text), Is.GreaterThan(Luminance(theme.Surface)));
            Assert.That(Luminance(theme.SubtleText), Is.GreaterThan(Luminance(theme.Background)));
            // Warning rows must be visually distinct from ordinary rows (in dark mode they are
            // a warmer, lighter tone; in light mode a pale yellow), so their luminance differs
            // from the surface by a visible margin.
            Assert.That(Math.Abs(Luminance(theme.WarningBackground) - Luminance(theme.Surface)),
                Is.GreaterThan(0.02));
            // The row text stays readable on the warning background.
            Assert.That(Luminance(theme.Text), Is.GreaterThan(Luminance(theme.WarningBackground)));
        }

        private static double Luminance(Color color)
        {
            // ITU-R BT.709 relative luminance, 0..1.
            return (0.2126 * color.R + 0.7152 * color.G + 0.0722 * color.B) / 255.0;
        }
    
        [Test]
        public void ApplyTo_EnablesDoubleBufferingForLists()
        {
            using (var grid = new System.Windows.Forms.DataGridView())
            using (var list = new DarkListBox())
            {
                UiTheme.Dark.ApplyTo(grid);
                UiTheme.Light.ApplyTo(list);

                var prop = typeof(System.Windows.Forms.Control).GetProperty(
                    "DoubleBuffered",
                    System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                Assert.True((bool)prop.GetValue(grid));
                Assert.True((bool)prop.GetValue(list));
            }
        }
}
}
