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

        /// <summary>True when the entry is a path pattern: path-form with a wildcard.</summary>
        public static bool IsPathPattern(string value)
        {
            return IsPathForm(value) && HasWildcard(value);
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
            if (segments.Length >= 3 && segments[0].Length == 0 && segments[1].Length == 0 &&
                (segments[2] == "?" || segments[2] == "."))
                return false; // a Win32 or device namespace prefix, not a share
            if (segments.Length >= 2 && segments[0].Length == 0 && segments[1].Length == 0)
                return true; // UNC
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

            var normalizedPath = path;
            if (normalizedPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                normalizedPath = @"\\" + normalizedPath.Substring(8);
            else if (normalizedPath.StartsWith(@"\\?\", StringComparison.Ordinal))
                normalizedPath = normalizedPath.Substring(4);
            if (normalizedPath.IndexOf('\\') < 0)
                return false; // a service owner has no path

            var patternSegments = SplitSegments(Upper(Normalize(pattern)));
            var pathSegments = SplitSegments(Upper(normalizedPath));
            var memo = new bool?[patternSegments.Length + 1, pathSegments.Length + 1];
            return MatchFrom(patternSegments, 0, pathSegments, 0, memo);
        }

        /// <summary>
        /// Returns the recursive directory pattern for <paramref name="folder"/>: the folder
        /// without trailing separators, followed by "\**".
        /// </summary>
        public static string ToDirectoryPattern(string folder)
        {
            if (string.IsNullOrWhiteSpace(folder))
                throw new ArgumentException("A folder is required.", nameof(folder));

            var trimmed = Normalize(folder.Trim()).TrimEnd('\\');
            return trimmed + "\\" + Globstar;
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
