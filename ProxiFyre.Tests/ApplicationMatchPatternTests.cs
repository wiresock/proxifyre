using NUnit.Framework;
using ProxiFyre.Configuration;
using System;

namespace ProxiFyre.Tests
{
    [TestFixture]
    public sealed class ApplicationMatchPatternTests
    {
        [TestCase("C:/Games/**", @"C:\Games\**")]
        [TestCase(@"C:\Mixed/Path\app.exe", @"C:\Mixed\Path\app.exe")]
        [TestCase("chrome", "chrome")]
        [TestCase("", "")]
        [TestCase(null, null)]
        public void NormalizeTurnsForwardSlashesIntoBackslashes(string value, string expected)
        {
            Assert.That(ApplicationMatchPattern.Normalize(value), Is.EqualTo(expected));
        }

        [TestCase(@"C:\Games\**", true)]
        [TestCase("C:/Games/*.exe", true)]
        [TestCase(@"**\Discord.exe", true)]
        [TestCase(@"C:\Games\", false)]
        [TestCase("chrome*", false)]
        [TestCase("", false)]
        [TestCase(@"\\?\UNC\server\share\", false)]
        [TestCase(@"\\?\C:\LongDir\", false)]
        [TestCase("//?/C:/LongDir/", false)]
        [TestCase(@"\\?\C:\Games\**", true)]
        [TestCase(@"\\?\C:\Game?\a.exe", true)]
        [TestCase(@"\??\C:\Tools\", false)]
        public void OnlyPathFormEntriesWithWildcardsArePatterns(string value, bool expected)
        {
            Assert.That(ApplicationMatchPattern.IsPathPattern(value), Is.EqualTo(expected));
        }

        [TestCase("chrome*", true)]
        [TestCase("*", true)]
        [TestCase("app?.exe", true)]
        [TestCase(@"**\app.exe", false)]
        [TestCase("chrome", false)]
        public void NameWildcardsAreDetected(string value, bool expected)
        {
            Assert.That(ApplicationMatchPattern.IsNameWithWildcard(value), Is.EqualTo(expected));
        }

        [TestCase(@"C:\Games\**", true)]
        [TestCase(@"c:\games\*.exe", true)]
        [TestCase(@"?:\Games\**", true)]
        [TestCase(@"*\Games\**", true)]
        [TestCase(@"**\Games\*.exe", true)]
        [TestCase(@"\\server\share\**", true)]
        [TestCase("//server/share/**", true)]
        [TestCase(@"Games\**", false)]
        [TestCase(@"\Games\**", false)]
        [TestCase(@"1:\Games\**", false)]
        [TestCase(@"\\?\C:\Games\**", false)]
        [TestCase(@"\\.\C:\Games\**", false)]
        [TestCase(@"\**\X.EXE", true)]
        [TestCase(@"\*\share\**", true)]
        [TestCase(@"\*\server\share\x.exe", true)]
        [TestCase(@"\*\x.exe", false)]
        [TestCase(@"\?*\x.exe", false)]
        public void AnchoringRequiresADriveAShareOrALeadingGlobstar(string pattern, bool expected)
        {
            Assert.That(ApplicationMatchPattern.IsAnchored(pattern), Is.EqualTo(expected));
        }

        // The same rules as netlib/test/proxy/app_match_pattern_test.cpp.
        [TestCase(@"C:\Games\**", @"C:\Games\a.exe", true)]
        [TestCase(@"C:\Games\**", @"C:\Games\x\y\b.exe", true)]
        [TestCase(@"C:\Games\**", @"C:\GamesOld\a.exe", false)]
        [TestCase(@"C:\Games\**", @"D:\Backup\C:\Games\a.exe", false)]
        [TestCase(@"c:/games/**", @"C:\GAMES\A.EXE", true)]
        [TestCase(@"C:\Games\*", @"C:\Games\Sub\a.exe", false)]
        [TestCase(@"C:\Games\a?.exe", @"C:\Games\ab.exe", true)]
        [TestCase(@"C:\Games\a?.exe", @"C:\Games\a.exe", false)]
        [TestCase(@"C:\Users\*\AppData\Local\Discord\app-*\Discord.exe", @"C:\Users\Bob\AppData\Local\Discord\app-1.0.9230\Discord.exe", true)]
        [TestCase(@"**\Discord.exe", @"D:\Apps\Discord\Discord.exe", true)]
        [TestCase(@"**\Discord.exe", @"D:\Apps\NotDiscord.exe", false)]
        [TestCase(@"C:\**\Bin\A.exe", @"C:\Bin\A.exe", true)]
        [TestCase(@"C:\**\B\**\B\C.exe", @"C:\B\C.exe", false)]
        [TestCase(@"C:\**\B\**\B\C.exe", @"C:\B\B\C.exe", true)]
        [TestCase(@"\\server\share\**", @"\\?\UNC\server\share\a.exe", true)]
        [TestCase(@"C:\Games\**", @"\\?\C:\Games\a.exe", true)]
        [TestCase(@"**\Dnscache", "Dnscache", false)]
        [TestCase(@"Games\**", @"C:\Games\a.exe", false)]
        [TestCase(@"C:\Игры\**", @"c:\игры\x.exe", true)]
        [TestCase(@"c:/игры/**", @"C:\Игры\Sub\x.exe", true)]
        [TestCase(@"C:\Straße\Stra?e.exe", @"c:\straße\straße.exe", true)]
        [TestCase(@"C:\Strasse\**", @"C:\Straße\x.exe", false)]
        [TestCase(@"\\?\**", @"\\X\share\a.exe", false)]
        [TestCase(@"\\?\*\**", @"\\A\B\A", false)]
        [TestCase(@"\\.\**", @"\\.\share\a.exe", false)]
        [TestCase(@"\\??\**", @"\\XY\share\a.exe", true)]
        [TestCase(@"\??\C:\**", @"\??\C:\a.exe", false)]
        [TestCase(@"C:\Games\**", @"\??\C:\Games\a.exe", true)]
        [TestCase(@"\\server\share\**", @"\??\UNC\server\share\a.exe", true)]
        [TestCase(@"C:\Tools\**", @"C:\Tools", false)]
        [TestCase(@"C:\Tools\**", @"C:\Tools\a", true)]
        [TestCase(@"C:\**\Tools\**", @"C:\x\Tools", false)]
        [TestCase(@"\\server\share\**", @"\\?\UNC\server\share", false)]
        public void MatchesTheWholeExecutablePathLikeTheEngine(string pattern, string path, bool expected)
        {
            Assert.That(ApplicationMatchPattern.IsMatch(pattern, path), Is.EqualTo(expected));
        }

        [TestCase(@"C:\Games", @"C:\Games\**")]
        [TestCase(@"C:\Games\", @"C:\Games\**")]
        [TestCase(@"C:\", @"C:\**")]
        [TestCase(@"\\server\share", @"\\server\share\**")]
        [TestCase(@"D:\Tools ", @"D:\Tools \**")]
        [TestCase(@"D:\Tools \", @"D:\Tools \**")]
        public void DirectoryPatternCoversTheFolderRecursively(string folder, string expected)
        {
            var pattern = ApplicationMatchPattern.ToDirectoryPattern(folder);

            Assert.That(pattern, Is.EqualTo(expected));
            Assert.That(ApplicationMatchPattern.IsPathPattern(pattern), Is.True);
            Assert.That(ApplicationMatchPattern.IsAnchored(pattern), Is.True);
        }

        [Test]
        public void ADirectoryPatternForAFolderEndingInASpaceMatchesOnlyThatFolder()
        {
            var pattern = ApplicationMatchPattern.ToDirectoryPattern(@"D:\Tools ");
            Assert.That(ApplicationMatchPattern.IsMatch(pattern, @"D:\Tools \x.exe"), Is.True);
            Assert.That(ApplicationMatchPattern.IsMatch(pattern, @"D:\Tools\x.exe"), Is.False);
        }

        [Test]
        public void DirectoryPatternRequiresAFolder()
        {
            Assert.Throws<ArgumentException>(() => ApplicationMatchPattern.ToDirectoryPattern(" "));
            Assert.Throws<ArgumentException>(() => ApplicationMatchPattern.ToDirectoryPattern(null));
        }

        [Test]
        public void DriveRootDirectoryPatternIsDetected()
        {
            Assert.That(ApplicationMatchPattern.IsDriveRootDirectoryPattern(@"C:\**"), Is.True);
            Assert.That(ApplicationMatchPattern.IsDriveRootDirectoryPattern(ApplicationMatchPattern.ToDirectoryPattern(@"D:\")), Is.True);
            Assert.That(ApplicationMatchPattern.IsDriveRootDirectoryPattern(@"C:\Windows\**"), Is.False);
            Assert.That(ApplicationMatchPattern.IsDriveRootDirectoryPattern(@"\\server\share\**"), Is.False);
        }

        [Test]
        public void ConsecutiveGlobstarsCanonicalizeToOne()
        {
            Assert.That(ApplicationMatchPattern.CanonicalizePattern(@"C:\Games\**\**"), Is.EqualTo(@"C:\Games\**"));
            Assert.That(ApplicationMatchPattern.CanonicalizePattern(@"**\**\chrome.exe"), Is.EqualTo(@"**\chrome.exe"));
            Assert.That(ApplicationMatchPattern.CanonicalizePattern(@"C:\Games\**"), Is.EqualTo(@"C:\Games\**"));
        }

        [TestCase(@"**\**", @"**\**")]
        [TestCase(@"**\**\**", @"**\**")]
        [TestCase(@"**/**", @"**\**")]
        public void GlobstarOnlyPatternsStayPathPatterns(string value, string expected)
        {
            var canonical = ApplicationMatchPattern.CanonicalizePattern(value);
            Assert.That(canonical, Is.EqualTo(expected));
            Assert.That(canonical, Is.Not.EqualTo(ApplicationMatchPattern.CanonicalizePattern("**")));
            Assert.That(ApplicationMatchPattern.IsPathPattern(canonical), Is.True);
        }

        [TestCase(@"C:\\Games\**", true)]
        [TestCase(@"C:\Games\**\", true)]
        [TestCase(@"\\server\share\**", false)]
        [TestCase(@"\**\x.exe", false)]
        [TestCase(@"C:\Games\**", false)]
        [TestCase(@"**\\fileserver\tools\**", false)]
        [TestCase(@"*\\**", false)]
        [TestCase(@"\\**\x.exe", false)]
        [TestCase(@"\\**\\x.exe", true)]
        [TestCase(@"C:\Games\\x.exe", true)]
        [TestCase(@"**\", true)]
        [TestCase(@"?\", true)]
        public void NonUncEmptySegmentsAreDetected(string value, bool expected)
        {
            Assert.That(ApplicationMatchPattern.HasNonUncEmptySegment(value), Is.EqualTo(expected));
        }

        [TestCase(@"**\*", true)]
        [TestCase(@"?:\**", true)]
        [TestCase(@"*:\**", true)]
        [TestCase(@"C:\**", false)]
        [TestCase(@"\**\*", false)]
        [TestCase(@"\\**\*", false)]
        [TestCase(@"**\chrome.exe", false)]
        [TestCase(@"*:\**\*", true)]
        [TestCase(@"*:\*", false)]
        [TestCase(@"*\*", false)]
        [TestCase(@"?:\*\**", false)] // a final "**" needs a name, so not files in a drive root
        [TestCase(@"**\?:\*", false)]
        [TestCase(@"**\*:\*", false)]
        [TestCase(@"**\*\*", true)]
        [TestCase(@"**\?:\**", true)]
        [TestCase(@"**\**\*", true)]
        [TestCase(@"**\C:\**", false)]
        [TestCase(@"**\?:", false)]
        public void UniversalLocationPatternsAreDetected(string pattern, bool expected)
        {
            Assert.That(ApplicationMatchPattern.CoversAnyLocation(pattern), Is.EqualTo(expected));
        }

        [TestCase(@"**\chrome.exe", true)]
        [TestCase(@"?:\**\*.exe", true)]
        [TestCase(@"?:\**", true)]
        [TestCase(@"C:\**\chrome.exe", false)]
        [TestCase(@"*:\chrome.exe", false)]
        [TestCase(@"C:\Games\*.exe", false)]
        [TestCase(@"**\?:\chrome.exe", false)]
        [TestCase(@"**\C:\*.exe", false)]
        public void PatternsReachingEveryFolderAreDetected(string pattern, bool expected)
        {
            Assert.That(ApplicationMatchPattern.CoversAnyFolder(pattern), Is.EqualTo(expected));
        }
    }
}
