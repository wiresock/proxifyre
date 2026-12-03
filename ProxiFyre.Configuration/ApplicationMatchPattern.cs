using System;
using System.Collections.Generic;
using System.Globalization;

namespace ProxiFyre.Configuration
{
    /// <summary>
    /// How the engine interprets an "appNames" or "excludes" entry, for validation and the GUI.
    /// The engine's matcher is netlib/src/proxy/app_match_pattern.h; the rules here must agree
    /// with it.
    /// </summary>
    /// <remarks>
    /// Every entry is normalized as it is configured: '/' becomes '\'. A path pattern is a
    /// path-form entry (one containing '\') with a '*' or '?' wildcard, and it is matched against
    /// the whole executable path: '?' matches one character other than '\', '*' matches any run
    /// of characters within one path segment, and a whole "**" segment matches zero or more
    /// segments. Neither wildcard can occur in a Windows file name, so no such entry matched a
    /// process before patterns were supported. Every other entry keeps its established meaning.
    /// Comparisons are case-insensitive.
    /// </remarks>
    public static class ApplicationMatchPattern
    {
        /// <summary>The segment that matches zero or more whole path segments.</summary>
        public const string Globstar = "**";

        private static readonly char[] Wildcards = { '*', '?' };

        /// <summary>
        /// Returns the entry as the engine stores it before upper-casing: '/' becomes '\'.
        /// Null stays null.
        /// </summary>
        public static string Normalize(string value)
        {
            return value?.Replace('/', '\\');
        }

        /// <summary>True when the entry contains '\' or '/', so it is matched against the full path.</summary>
        public static bool IsPathForm(string value)
        {
            return value != null && (value.IndexOf('\\') >= 0 || value.IndexOf('/') >= 0);
        }

        /// <summary>True when the entry contains a '*' or '?' wildcard.</summary>
        public static bool HasWildcard(string value)
        {
            return value != null && value.IndexOfAny(Wildcards) >= 0;
        }

        /// <summary>
        /// True when the entry is a path pattern: path-form with a wildcard. The '?' of a leading
        /// "\\?\" prefix is not a wildcard, so "\\?\UNC\server\share\" stays a substring entry.
        /// </summary>
        public static bool IsPathPattern(string value)
        {
            if (!IsPathForm(value))
                return false;
            var normalized = Normalize(value);
            return HasWildcard(normalized.Substring(LongPathPrefixLength(normalized)));
        }

        /// <summary>
        /// Returns a plain path without a leading "\\?\" or "\??\" prefix, and "\\?\UNC\server" or
        /// "\??\UNC\server" as "\\server", the form the engine matches path patterns against.
        /// </summary>
        public static string WithoutLongPathPrefix(string value)
        {
            if (value == null)
                return null;
            var prefix = LongPathPrefixLength(value);
            if (prefix != 0 && value.Length > prefix + 3 &&
                string.Compare(value, prefix, "UNC\\", 0, 4, StringComparison.OrdinalIgnoreCase) == 0)
                return @"\\" + value.Substring(prefix + 4);
            return value.Substring(prefix);
        }

        /// <summary>
        /// True when a pattern starts with a "\\?", "\\.", or "\??" namespace segment ("\\?\C:\...",
        /// "\\.\C:\...", "\??\C:\..."). Such a pattern never matches, in the engine
        /// (has_namespace_prefix) and here.
        /// </summary>
        private static bool HasNamespacePrefix(string[] segments)
        {
            return (segments.Length >= 3 && segments[0].Length == 0 && segments[1].Length == 0 &&
                    (segments[2] == "?" || segments[2] == ".")) ||
                   (segments.Length >= 2 && segments[0].Length == 0 && segments[1] == "??");
        }

        /// <summary>
        /// Length of a leading Win32 "\\?\" or NT "\??\" prefix, or 0. Its '?' characters are part
        /// of the prefix, not wildcards.
        /// </summary>
        internal static int LongPathPrefixLength(string value)
        {
            return value.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                   value.StartsWith(@"\??\", StringComparison.Ordinal)
                ? 4
                : 0;
        }

        /// <summary>
        /// True when a file-name entry (no path separator) contains a wildcard. Wildcards are
        /// supported only in path patterns, so such an entry never matches a process.
        /// </summary>
        public static bool IsNameWithWildcard(string value)
        {
            return !IsPathForm(value) && HasWildcard(value);
        }

        /// <summary>
        /// True when a path pattern can match a full executable path at all: it starts with a
        /// share ("\\server\..."), with a "**" segment, or with a first segment that can match a
        /// drive such as "C:" (wildcards included, for example "?:"). Entries are not stripped of
        /// a "\\?\" or "\\.\" prefix, so a pattern written with one never matches.
        /// </summary>
        public static bool IsAnchored(string pattern)
        {
            var segments = SplitSegments(Normalize(pattern));
            if (segments.Length == 0)
                return false;
            if (HasNamespacePrefix(segments))
                return false; // a Win32 or device namespace prefix, not a share
            // A leading "\\" is a UNC share. A single leading "\" also matches a UNC path when
            // the rest can stand for the share ("\**\x.exe" matches "\\server\share\x.exe").
            if (segments[0].Length == 0 && segments.Length >= 2 &&
                (segments[1].Length == 0 || StartsWithSingleSeparatorShare(segments)))
                return true;
            if (segments[0] == Globstar)
                return true;
            for (var letter = 'A'; letter <= 'Z'; letter++)
            {
                if (SegmentMatches(segments[0], letter + ":"))
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Matches a path pattern against a full executable path, as the engine does.
        /// </summary>
        public static bool IsMatch(string pattern, string path)
        {
            if (string.IsNullOrEmpty(pattern) || string.IsNullOrEmpty(path))
                return false;

            var normalizedPath = WithoutLongPathPrefix(path);
            if (normalizedPath.IndexOf('\\') < 0)
                return false; // a service owner has no path

            var patternSegments = SplitSegments(Upper(Normalize(pattern)));
            if (HasNamespacePrefix(patternSegments))
                return false; // as in the engine: paths are matched without such a prefix
            if (patternSegments[patternSegments.Length - 1] == Globstar)
            {
                // A final "**" matches one or more segments, as in the engine: "C:\Games\**" is
                // everything beneath C:\Games, not C:\Games itself, so it reads as "C:\Games\**\*".
                Array.Resize(ref patternSegments, patternSegments.Length + 1);
                patternSegments[patternSegments.Length - 1] = "*";
            }
            var pathSegments = SplitSegments(Upper(normalizedPath));
            var memo = new bool?[patternSegments.Length + 1, pathSegments.Length + 1];
            return MatchFrom(patternSegments, 0, pathSegments, 0, memo);
        }

        /// <summary>
        /// Returns the recursive directory pattern for <paramref name="folder"/>: the folder
        /// without trailing separators, followed by "\**". The folder is kept as given otherwise: a
        /// folder name may end with a space ("D:\Tools "), so whitespace is not trimmed.
        /// </summary>
        public static string ToDirectoryPattern(string folder)
        {
            if (string.IsNullOrWhiteSpace(folder))
                throw new ArgumentException("A folder is required.", nameof(folder));

            var trimmed = Normalize(folder).TrimEnd('\\');
            return trimmed + "\\" + Globstar;
        }

        /// <summary>
        /// True when <paramref name="pattern"/> is a recursive rule for a drive root, such as
        /// "C:\**", which matches every program on that drive.
        /// </summary>
        public static bool IsDriveRootDirectoryPattern(string pattern)
        {
            var value = Normalize(pattern);
            return value != null &&
                   value.Length == 5 &&
                   char.IsLetter(value[0]) &&
                   value[1] == ':' &&
                   value[2] == '\\' &&
                   value[3] == '*' &&
                   value[4] == '*';
        }

        /// <summary>
        /// Collapses consecutive "**" segments so that "C:\Games\**" and "C:\Games\**\**" compare
        /// equal. Entries are otherwise kept as typed; this is only for duplicate detection. The
        /// result stays a path pattern: "**\**\**" becomes "**\**" (every program), never "**",
        /// which has no separator and is a name entry that matches nothing.
        /// </summary>
        public static string CanonicalizePattern(string value)
        {
            var normalized = Normalize(value);
            if (!IsPathPattern(normalized))
                return normalized;

            var segments = SplitSegments(normalized);
            var collapsed = new List<string>(segments.Length);
            foreach (var segment in segments)
            {
                if (segment == Globstar && collapsed.Count > 0 && collapsed[collapsed.Count - 1] == Globstar)
                    continue;
                collapsed.Add(segment);
            }

            if (collapsed.Count == 1)
                collapsed.Add(Globstar); // only "**" segments: keep a separator
            return string.Join("\\", collapsed);
        }

        /// <summary>
        /// True when a path-form entry has an empty segment that no real executable path can
        /// match. Only a UNC path has empty segments, its first two, so an empty segment is
        /// allowed only where the segments before it can match none or one of them and a file
        /// name can still follow: "\\server\share\**", "\**\x.exe", and "**\\server\share\**"
        /// are fine, "C:\\Games\**" (a doubled separator) and "C:\Games\**\" never match.
        /// </summary>
        public static bool HasNonUncEmptySegment(string value)
        {
            var segments = SplitSegments(Normalize(value));
            for (var index = 0; index < segments.Length; index++)
            {
                if (segments[index].Length != 0)
                    continue;
                if (index == segments.Length - 1)
                    return true; // a file name is never empty
                if (!CanMatchUncLead(segments, index))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Whether the first <paramref name="count"/> segments can match none, or exactly one, of
        /// the empty segments a UNC path starts with.
        /// </summary>
        private static bool CanMatchUncLead(string[] segments, int count)
        {
            var prefix = new string[count];
            Array.Copy(segments, prefix, count);
            return MatchFrom(prefix, 0, new string[0], 0, new bool?[count + 1, 1]) ||
                   MatchFrom(prefix, 0, new[] { string.Empty }, 0, new bool?[count + 1, 2]);
        }

        /// <summary>
        /// Program paths on several drives and at several depths. A pattern that matches all of
        /// them, with a file-name segment that matches any name, matches every program on every
        /// drive letter.
        /// </summary>
        private static readonly string[] SampleProgramPaths =
        {
            @"C:\F",
            @"M:\x\F",
            @"D:\Program Files\Vendor\F",
            @"Z:\Users\Name\AppData\Local\Programs\Tool 1.0\bin\F"
        };

        /// <summary>
        /// True when a path pattern can match an executable on every drive letter, at any depth,
        /// such as "**\*", "?:\**", or "**\?:\**". It is decided by matching sample program
        /// paths, so leading "**" segments are judged by what they really match: "**\?:\*", like
        /// "*:\*", matches only programs directly in a drive root and does not count, and neither
        /// does "C:\**", which depends on the drive. Shares are not considered ("?:\**" does not
        /// match "\\server\share\x.exe"); the shadowing warnings that use this assume programs run
        /// from a drive letter.
        /// </summary>
        public static bool CoversAnyLocation(string pattern)
        {
            return CoversSampleLocations(pattern, 0);
        }

        /// <summary>
        /// Like <see cref="CoversAnyLocation"/>, but a program directly in a drive root
        /// ("C:\x.exe") need not match: "?:\*\**" covers every program in a folder on every drive.
        /// Used only to judge how broad an entry is, never to decide that one entry shadows another.
        /// </summary>
        internal static bool CoversAnyLocationBelowDriveRoot(string pattern)
        {
            return CoversSampleLocations(pattern, 1);
        }

        private static bool CoversSampleLocations(string pattern, int firstSample)
        {
            var segments = SplitSegments(Normalize(pattern));
            if (segments.Length == 0 || !IsAnyFolderSegment(segments[segments.Length - 1]))
                return false; // the file name must be able to be anything
            for (var index = firstSample; index < SampleProgramPaths.Length; index++)
            {
                if (!IsMatch(pattern, SampleProgramPaths[index]))
                    return false;
            }

            return true;
        }

        /// <summary>
        /// True when the folders of a path pattern, everything before its file-name segment, can
        /// be any folders on any drive letter (see <see cref="CoversAnyLocation"/>):
        /// "**\chrome.exe", "?:\**\*.exe", and "?:\**" do, while "C:\**\chrome.exe",
        /// "*:\chrome.exe", and "**\?:\chrome.exe" do not.
        /// </summary>
        public static bool CoversAnyFolder(string pattern)
        {
            return CoversFolders(pattern, CoversAnyLocation);
        }

        /// <summary>
        /// Like <see cref="CoversAnyFolder"/>, but the folders need not include a drive root
        /// (see <see cref="CoversAnyLocationBelowDriveRoot"/>).
        /// </summary>
        internal static bool CoversAnyFolderBelowDriveRoot(string pattern)
        {
            return CoversFolders(pattern, CoversAnyLocationBelowDriveRoot);
        }

        private static bool CoversFolders(string pattern, Func<string, bool> coversLocations)
        {
            var segments = SplitSegments(Normalize(pattern));
            if (segments.Length < 2)
                return false;
            if (segments[segments.Length - 1] == Globstar)
                return coversLocations(pattern); // "?:\**" reaches every folder itself
            segments[segments.Length - 1] = "*";
            return coversLocations(string.Join("\\", segments));
        }

        internal static bool IsAnyFolderSegment(string segment)
        {
            return segment == Globstar || (segment.Length > 0 && segment.Trim('*').Length == 0);
        }

        /// <summary>
        /// True when a pattern that starts with a single '\' can match a UNC path: its second
        /// segment can match the share's second empty segment, and the rest can cover the
        /// server, the share, and a file name (three or more segments, or a "**").
        /// </summary>
        private static bool StartsWithSingleSeparatorShare(string[] segments)
        {
            if (segments.Length < 2 || segments[0].Length != 0 || segments[1].Length == 0 ||
                !SegmentMatches(segments[1], string.Empty))
                return false;
            if (segments.Length >= 5)
                return true;
            for (var index = 1; index < segments.Length; index++)
            {
                if (segments[index] == Globstar)
                    return true;
            }

            return false;
        }

        internal static string[] SplitSegments(string value)
        {
            return value == null ? new string[0] : value.Split('\\');
        }

        internal static bool SegmentMatches(string pattern, string text)
        {
            var p = 0;
            var t = 0;
            var star = -1;
            var resume = 0;
            while (t < text.Length)
            {
                if (p < pattern.Length && pattern[p] == '*')
                {
                    star = p++;
                    resume = t;
                }
                else if (p < pattern.Length &&
                         (pattern[p] == '?' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(text[t])))
                {
                    p++;
                    t++;
                }
                else if (star >= 0)
                {
                    p = star + 1;
                    t = ++resume;
                }
                else
                {
                    return false;
                }
            }

            while (p < pattern.Length && pattern[p] == '*')
                p++;
            return p == pattern.Length;
        }

        private static bool MatchFrom(string[] pattern, int i, string[] path, int j, bool?[,] memo)
        {
            var cached = memo[i, j];
            if (cached.HasValue)
                return cached.Value;

            bool result;
            if (i == pattern.Length)
            {
                result = j == path.Length;
            }
            else if (pattern[i] == Globstar)
            {
                result = false;
                for (var k = j; k <= path.Length && !result; k++)
                    result = MatchFrom(pattern, i + 1, path, k, memo);
            }
            else
            {
                result = j < path.Length && SegmentMatches(pattern[i], path[j]) &&
                         MatchFrom(pattern, i + 1, path, j + 1, memo);
            }

            memo[i, j] = result;
            return result;
        }

        private static string Upper(string value)
        {
            return value.ToUpper(CultureInfo.InvariantCulture);
        }
    }
}
