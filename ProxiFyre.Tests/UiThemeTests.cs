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
            Assert.That(UiTheme.Resolve(UiThemeMode.System, false, () => true).IsDark, Is.True);
            Assert.That(UiTheme.Resolve(UiThemeMode.System, false, () => false).IsDark, Is.False);

            // The light palette is system colors and stock controls, so it follows a
            // high-contrast scheme; the dark palette's fixed colors would override it.
            Assert.That(UiTheme.Resolve(UiThemeMode.System, true, () => true).IsDark, Is.False);

            // Explicit choices are honored either way.
            Assert.That(UiTheme.Resolve(UiThemeMode.Dark, true, () => false).IsDark, Is.True);
            Assert.That(UiTheme.Resolve(UiThemeMode.Light, false, () => true).IsDark, Is.False);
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
    }
}
