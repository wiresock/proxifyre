// Application path patterns (app_match_pattern.h).
//
// process_routing_policy.h matches "appNames" and "excludes" entries containing '\' and a '*' or
// '?' wildcard against the owner's whole executable path with match_path_pattern(), and stores
// every entry normalized ('/' becomes '\') and upper-cased. These tests cover the pattern rules
// themselves; owner_routing_policy_test.cpp covers their use in routing decisions.
//
// The header has no Windows dependencies, so this file also builds outside the Windows test
// project (see netlib/test/portable/run-portable-tests.sh).

#include "pch.h"
#include "../../src/proxy/app_match_pattern.h"
#include "../../src/tools/invariant_case.h"

#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace
{
    using proxy::is_path_match_entry;
    using proxy::is_path_match_pattern;
    using proxy::match_path_pattern;
    using proxy::normalize_app_match_entry;

    struct pattern_case
    {
        std::wstring_view pattern;
        std::wstring_view path;
        bool matches;
    };

    std::string narrow(const std::wstring_view text)
    {
        std::string result;
        for (const wchar_t c : text)
            result.push_back(c < 0x80 ? static_cast<char>(c) : '?');
        return result;
    }

    void expect_cases(const std::initializer_list<pattern_case> cases)
    {
        for (const auto& [pattern, path, matches] : cases)
        {
            EXPECT_EQ(match_path_pattern(pattern, path), matches)
                << "pattern \"" << narrow(pattern) << "\" path \"" << narrow(path) << "\"";
        }
    }

    TEST(AppMatchPatternTest, NormalizationTurnsForwardSlashesIntoBackslashes)
    {
        EXPECT_EQ(normalize_app_match_entry(L"C:/Games/**"), L"C:\\Games\\**");
        EXPECT_EQ(normalize_app_match_entry(L"C:\\Mixed/Path\\app.exe"), L"C:\\Mixed\\Path\\app.exe");
        EXPECT_EQ(normalize_app_match_entry(L"//server/share/app.exe"), L"\\\\server\\share\\app.exe");
        EXPECT_EQ(normalize_app_match_entry(L"chrome"), L"chrome") << "name entries are unchanged";
        EXPECT_EQ(normalize_app_match_entry(L""), L"") << "the catch-all is unchanged";
    }

    TEST(AppMatchPatternTest, OnlyPathFormEntriesWithWildcardsArePatterns)
    {
        EXPECT_TRUE(is_path_match_pattern(L"C:\\GAMES\\**"));
        EXPECT_TRUE(is_path_match_pattern(L"**\\DISCORD.EXE"));
        EXPECT_TRUE(is_path_match_pattern(L"C:\\APP?\\A.EXE"));
        EXPECT_FALSE(is_path_match_pattern(L"C:\\GAMES\\")) << "a plain path stays a substring entry";
        EXPECT_FALSE(is_path_match_pattern(L"CHROME*")) << "name-form wildcards are not patterns";
        EXPECT_FALSE(is_path_match_pattern(L""));
        // The '?' of a long-path prefix is not a wildcard: such entries stay substrings.
        EXPECT_FALSE(is_path_match_pattern(L"\\\\?\\UNC\\VPNHOST\\SHARE\\"));
        EXPECT_FALSE(is_path_match_pattern(L"\\\\?\\C:\\LONGDIR\\"));
        EXPECT_TRUE(is_path_match_pattern(L"\\\\?\\C:\\GAMES\\**"));
        EXPECT_TRUE(is_path_match_pattern(L"\\\\?\\C:\\GAME?\\A.EXE"));
        // A pattern written with a namespace prefix never matches; its '?' is not a wildcard.
        EXPECT_FALSE(proxy::match_path_pattern(L"\\\\?\\**", L"\\\\X\\SHARE\\A.EXE"));
        EXPECT_FALSE(proxy::match_path_pattern(L"\\\\?\\*\\**", L"\\\\A\\B\\A"));
        EXPECT_FALSE(proxy::match_path_pattern(L"\\\\.\\**", L"\\\\.\\SHARE\\A.EXE"));
        EXPECT_TRUE(proxy::match_path_pattern(L"\\\\??\\**", L"\\\\XY\\SHARE\\A.EXE"));
        EXPECT_FALSE(proxy::match_path_pattern(L"\\??\\C:\\**", L"\\??\\C:\\A.EXE"));
        // NT "\??\" paths are matched like "\\?\" paths, and such entries stay substrings.
        EXPECT_TRUE(proxy::match_path_pattern(L"C:\\WINDOWS\\**", L"\\??\\C:\\WINDOWS\\SYSTEM32\\X.EXE"));
        EXPECT_TRUE(proxy::match_path_pattern(L"\\\\S\\SH\\**", L"\\??\\UNC\\S\\SH\\X.EXE"));
        EXPECT_FALSE(is_path_match_pattern(L"\\??\\C:\\TOOLS\\"));
        // A final "**" needs at least one segment: the folder itself is not beneath it.
        EXPECT_FALSE(proxy::match_path_pattern(L"C:\\TOOLS\\**", L"C:\\TOOLS"));
        EXPECT_TRUE(proxy::match_path_pattern(L"C:\\TOOLS\\**", L"C:\\TOOLS\\A"));
        EXPECT_FALSE(proxy::match_path_pattern(L"C:\\**\\TOOLS\\**", L"C:\\X\\TOOLS"));
        EXPECT_TRUE(proxy::match_path_pattern(L"C:\\**\\TOOLS\\**", L"C:\\X\\TOOLS\\A"));
        EXPECT_FALSE(proxy::match_path_pattern(L"\\\\S\\SH\\**", L"\\\\?\\UNC\\S\\SH"));
        EXPECT_TRUE(is_path_match_entry(L"C:\\GAMES"));
        EXPECT_FALSE(is_path_match_entry(L"CHROME.EXE"));
    }

    TEST(AppMatchPatternTest, RecursiveDirectoryPatternMatchesEverythingBeneathIt)
    {
        expect_cases({
            { L"C:\\GAMES\\**", L"C:\\GAMES\\A.EXE", true },
            { L"C:\\GAMES\\**", L"C:\\GAMES\\X\\Y\\Z\\B.EXE", true },
            { L"C:\\GAMES\\**", L"C:\\GAMESOLD\\A.EXE", false },
            { L"C:\\GAMES\\**", L"D:\\GAMES\\A.EXE", false },
            { L"C:\\GAMES\\**", L"D:\\BACKUP\\C:\\GAMES\\A.EXE", false },
            { L"C:\\PROGRAM FILES\\FOO\\**", L"C:\\PROGRAM FILES\\FOO\\BIN\\FOO.EXE", true },
            { L"C:\\PROGRAM FILES\\FOO\\**", L"C:\\PROGRAM FILES (X86)\\FOO\\FOO.EXE", false },
        });
    }

    TEST(AppMatchPatternTest, SingleStarAndQuestionMarkStayWithinOneSegment)
    {
        expect_cases({
            { L"C:\\GAMES\\*", L"C:\\GAMES\\A.EXE", true },
            { L"C:\\GAMES\\*", L"C:\\GAMES\\SUB\\A.EXE", false },
            { L"C:\\GAMES\\*.EXE", L"C:\\GAMES\\A.EXE", true },
            { L"C:\\GAMES\\*.EXE", L"C:\\GAMES\\A.EXE.BAK", false },
            { L"C:\\GAMES\\A?.EXE", L"C:\\GAMES\\AB.EXE", true },
            { L"C:\\GAMES\\A?.EXE", L"C:\\GAMES\\A.EXE", false },
            { L"C:\\GAMES\\A?.EXE", L"C:\\GAMES\\ABC.EXE", false },
            { L"C:\\GAMES?A.EXE", L"C:\\GAMES\\A.EXE", false },
            { L"C:\\*\\A.EXE", L"C:\\X\\A.EXE", true },
            { L"C:\\*\\A.EXE", L"C:\\X\\Y\\A.EXE", false },
            { L"C:\\**X\\A.EXE", L"C:\\YYX\\A.EXE", true },
            { L"C:\\**X\\A.EXE", L"C:\\Y\\X\\A.EXE", false },
            { L"C:\\A*B*C\\X.EXE", L"C:\\AXXBYYBC\\X.EXE", true },
            { L"C:\\A*B*C\\X.EXE", L"C:\\AXXBYYBD\\X.EXE", false },
        });
    }

    TEST(AppMatchPatternTest, VersionedFolderOfAPerUserInstallMatches)
    {
        // Issue #99: the Discord folder name changes with every update.
        const std::wstring_view pattern = L"C:\\USERS\\*\\APPDATA\\LOCAL\\DISCORD\\APP-*\\DISCORD.EXE";
        expect_cases({
            { pattern, L"C:\\USERS\\ALICE\\APPDATA\\LOCAL\\DISCORD\\APP-1.0.9212\\DISCORD.EXE", true },
            { pattern, L"C:\\USERS\\BOB\\APPDATA\\LOCAL\\DISCORD\\APP-1.0.9230\\DISCORD.EXE", true },
            { pattern, L"C:\\USERS\\BOB\\APPDATA\\LOCAL\\DISCORD\\UPDATE.EXE", false },
            { L"C:\\USERS\\*\\APPDATA\\LOCAL\\DISCORD\\**", L"C:\\USERS\\BOB\\APPDATA\\LOCAL\\DISCORD\\UPDATE.EXE", true },
        });
    }

    TEST(AppMatchPatternTest, GlobstarMatchesZeroOrMoreWholeSegments)
    {
        expect_cases({
            { L"**\\DISCORD.EXE", L"C:\\DISCORD.EXE", true },
            { L"**\\DISCORD.EXE", L"D:\\APPS\\DISCORD\\DISCORD.EXE", true },
            { L"**\\DISCORD.EXE", L"D:\\APPS\\NOTDISCORD.EXE", false },
            { L"C:\\**\\BIN\\A.EXE", L"C:\\BIN\\A.EXE", true },
            { L"C:\\**\\BIN\\A.EXE", L"C:\\X\\Y\\BIN\\A.EXE", true },
            { L"C:\\**\\BIN\\A.EXE", L"C:\\X\\BIN\\Y\\A.EXE", false },
            { L"C:\\**\\BIN\\**\\A.EXE", L"C:\\X\\BIN\\Y\\A.EXE", true },
            { L"C:\\**\\BIN\\**\\A.EXE", L"C:\\BIN\\A.EXE", true },
            { L"C:\\**\\BIN\\**\\A.EXE", L"C:\\X\\Y\\A.EXE", false },
            { L"**\\X\\**\\Y\\**", L"C:\\A\\X\\B\\Y\\C.EXE", true },
            { L"**\\X\\**\\Y\\**", L"C:\\A\\Y\\B\\X\\C.EXE", false },
            { L"**\\**\\A.EXE", L"C:\\A.EXE", true },
            { L"C:\\**\\**", L"C:\\A\\B.EXE", true },
            { L"C:\\A\\**\\A\\B.EXE", L"C:\\A\\B.EXE", false } ,
            { L"C:\\A\\**\\A\\B.EXE", L"C:\\A\\A\\B.EXE", true },
        });
    }

    TEST(AppMatchPatternTest, MiddleBlocksDoNotOverlapTheLastBlock)
    {
        expect_cases({
            // The middle block "B" must lie strictly before the last block "B\C.EXE".
            { L"C:\\**\\B\\**\\B\\C.EXE", L"C:\\B\\C.EXE", false },
            { L"C:\\**\\B\\**\\B\\C.EXE", L"C:\\B\\B\\C.EXE", true },
            { L"C:\\**\\X\\**\\X.EXE", L"C:\\X.EXE", false },
            // Leftmost placement of the middle block still finds a later match.
            { L"C:\\**\\B\\C\\**\\D.EXE", L"C:\\B\\X\\B\\C\\D.EXE", true },
        });
    }

    TEST(AppMatchPatternTest, PatternMatchesTheWholePathOnly)
    {
        expect_cases({
            { L"C:\\GAMES\\*.EXE", L"X:\\C:\\GAMES\\A.EXE", false },
            { L"\\GAMES\\*.EXE", L"C:\\GAMES\\A.EXE", false },
            { L"GAMES\\**", L"C:\\GAMES\\A.EXE", false },
            { L"C:\\GAMES\\A.EX?", L"C:\\GAMES\\A.EXE\\B", false },
        });
    }

    TEST(AppMatchPatternTest, UncAndWin32PrefixedPathsMatch)
    {
        expect_cases({
            { L"\\\\SERVER\\SHARE\\**", L"\\\\SERVER\\SHARE\\TOOLS\\A.EXE", true },
            { L"\\\\SERVER\\SHARE\\**", L"\\\\OTHER\\SHARE\\A.EXE", false },
            { L"\\\\SERVER\\SHARE\\**", L"\\\\?\\UNC\\SERVER\\SHARE\\A.EXE", true },
            { L"\\\\*\\SHARE\\*.EXE", L"\\\\?\\UNC\\HOST\\SHARE\\A.EXE", true },
            { L"C:\\GAMES\\**", L"\\\\?\\C:\\GAMES\\A.EXE", true },
            { L"**\\A.EXE", L"\\\\?\\UNC\\HOST\\SHARE\\A.EXE", true },
            { L"C:\\GAMES\\**", L"\\\\?\\UNC\\C:\\GAMES\\A.EXE", false },
            // "\\?\UNC" without a following "\" is not a UNC prefix: "\\?\UNCX\A" strips only "\\?\".
            { L"**\\X\\A", L"\\\\?\\UNCX\\A", false },
            { L"**\\UNCX\\A", L"\\\\?\\UNCX\\A", true },
            { L"**", L"\\\\?\\UNC", false },
            { L"C:\\**", L"\\\\?\\UNC", false },
            // "\\?\UNC\S\X" is "\\S\X": two empty segments, then S and X.
            { L"*\\S\\X", L"\\\\?\\UNC\\S\\X", false },
            { L"\\*\\X", L"\\\\?\\UNC\\S\\X", false },
            { L"**\\*\\*\\*\\X", L"\\\\?\\UNC\\S\\X", true },
            { L"**\\*\\*\\*\\*\\X", L"\\\\?\\UNC\\S\\X", false },
            { L"*\\*\\S\\**", L"\\\\?\\UNC\\S\\X", true },
        });
    }

    TEST(AppMatchPatternTest, OwnersWithoutAPathNeverMatch)
    {
        // A service resolved by its service tag is named after the service and has no path.
        expect_cases({
            { L"**\\DNSCACHE", L"DNSCACHE", false },
            { L"**", L"DNSCACHE", false },
            { L"C:\\**", L"", false },
            { L"", L"C:\\A.EXE", false },
        });
    }


    TEST(AppMatchPatternTest, DoubleStarInsideASegmentBehavesLikeASingleStar)
    {
        // "**" is a globstar only as a whole segment; "APP**" is the same as "APP*".
        expect_cases({
            { L"C:\\APP**\\X.EXE", L"C:\\APPLE\\X.EXE", true },
            { L"C:\\APP**\\X.EXE", L"C:\\APPLE\\SUB\\X.EXE", false },
            { L"C:\\**APP\\X.EXE", L"C:\\APPLE\\X.EXE", false },
            { L"C:\\**APP\\X.EXE", L"C:\\THEAPP\\X.EXE", true },
            { L"C:\\***\\X.EXE", L"C:\\APPLE\\X.EXE", true },
            { L"C:\\***\\X.EXE", L"C:\\A\\B\\X.EXE", false },
        });
    }

    TEST(AppMatchPatternTest, EmptySegmentsInTheMiddleDoNotOverlapTheLastBlock)
    {
        expect_cases({
            { L"A\\**\\B\\\\**\\C", L"A\\B\\\\C", true },
            { L"A\\**\\B\\\\**\\C", L"A\\B\\C", false },
            { L"A\\**\\\\**\\B", L"A\\\\B", true },
            { L"A\\**\\\\**\\B", L"A\\B", false },
            { L"*\\**\\X\\\\**\\*", L"A\\X\\\\B", true },
            { L"*\\**\\X\\\\**\\*", L"A\\X\\B", false },

            // Trailing empty path segments plus a middle "*" and a last "*": end == suffix_start
            // must not count as a successful placement of the middle block.
            { L"**\\A\\*\\**\\*", L"A\\", false },
            { L"**\\A\\*\\**\\*", L"X\\A\\", false },
            { L"A\\**\\B\\*\\**\\*", L"A\\B\\", false },
        });
    }

    TEST(AppMatchPatternTest, InvariantUppercaseFoldsNonAsciiLetters)
    {
        // Entries and paths are folded once, before matching, with invariant Unicode uppercase.
        // The mapping is one code unit to one, as in .NET ToUpperInvariant, which the validator
        // uses: "ß" is left unchanged rather than expanded to "SS", so '?' matches it.
        const auto fold = [](std::wstring value)
        {
            return tools::strings::to_upper_invariant(proxy::normalize_app_match_entry(std::move(value)));
        };
        EXPECT_EQ(fold(L"c:/игры/**"), fold(L"C:\\Игры\\**"));
        EXPECT_TRUE(proxy::match_path_pattern(fold(L"c:/игры/**"), fold(L"C:\\Игры\\x.exe")));
        EXPECT_TRUE(proxy::match_path_pattern(fold(L"C:\\Игры\\**"), fold(L"c:\\игры\\Sub\\x.exe")));
        EXPECT_FALSE(proxy::match_path_pattern(fold(L"C:\\Игры\\**"), fold(L"C:\\Игрушки\\x.exe")));
        EXPECT_EQ(fold(L"straße"), std::wstring(L"STRAßE"));
        EXPECT_TRUE(proxy::match_path_pattern(fold(L"C:\\Straße\\Stra?e.exe"), fold(L"c:\\straße\\straße.exe")));
        EXPECT_FALSE(proxy::match_path_pattern(fold(L"C:\\Strasse\\**"), fold(L"C:\\Straße\\x.exe")));
        EXPECT_EQ(fold(L"\u01DD"), std::wstring(L"\u018E"));
        // Letters beyond Latin-1 fold the same way on Windows (LCMapStringEx) and in the fallback.
        EXPECT_EQ(fold(L"\u0253\u0561\u1EA1\u03F2\uFF41\u1F80"),
            std::wstring(L"\u0181\u0531\u1EA0\u03F9\uFF21\u1F88"));
        // The generated fallback table covers the whole BMP with the Unicode simple mapping, so
        // it maps long s (U+017F) to 'S'. Windows invariant casing, which the engine and the
        // .NET Framework validator use there, leaves it unchanged.
        EXPECT_EQ(tools::strings::detail::simple_upper(L'\u017F'), L'S');
#ifdef _WIN32
        EXPECT_EQ(fold(L"\u017F"), std::wstring(L"\u017F"));
#endif
        // The fallback table walks runs with a stride; skipping that check would map Ă (U+0102)
        // to ā. The uppercase Ă is unchanged; ă (U+0101) maps to Ā (U+0100).
        EXPECT_EQ(tools::strings::detail::simple_upper(L'\u0102'), L'\u0102');
        EXPECT_EQ(tools::strings::detail::simple_upper(L'\u0101'), L'\u0100');
        EXPECT_EQ(fold(L"\u0131"), std::wstring(L"\u0131")) << ".NET leaves dotless i unchanged";
        // Invariant casing, not Turkish: "i" becomes "I", and dotted capital I stays as it is.
        EXPECT_EQ(fold(L"i"), std::wstring(L"I"));
        EXPECT_EQ(fold(L"\u0130"), std::wstring(L"\u0130"));
        EXPECT_TRUE(proxy::match_path_pattern(fold(L"C:\\Stra?e\\**"), fold(L"C:\\Straße\\x.exe")));
        EXPECT_FALSE(proxy::match_path_pattern(fold(L"C:\\Straße\\**"), fold(L"C:\\STRASSE\\x.exe")));
    }

    TEST(AppMatchPatternTest, EmptySegmentsAreLiteral)
    {
        expect_cases({
            { L"C:\\GAMES\\*", L"C:\\GAMES\\", true },
            { L"C:\\GAMES\\?", L"C:\\GAMES\\", false },
            { L"C:\\\\GAMES\\*.EXE", L"C:\\GAMES\\A.EXE", false },
        });
    }

    TEST(AppMatchPatternTest, LongPathsStayLinear)
    {
        // A deep path and several globstars: leftmost placement keeps this cheap.
        std::wstring path = L"C:";
        for (int i = 0; i < 2000; ++i)
            path += L"\\D";
        path += L"\\A.EXE";
        EXPECT_FALSE(match_path_pattern(L"C:\\**\\X\\**\\Y\\**\\Z\\**\\A.EXE", path));
        EXPECT_TRUE(match_path_pattern(L"C:\\**\\D\\**\\D\\**\\D\\**\\A.EXE", path));
    }


    // The path the matcher actually compares after it strips a "\\?\" or "\??\" prefix, or
    // reads "\\?\UNC\..." or "\??\UNC\..." as "\\...".
    std::wstring path_seen_by_matcher(std::wstring path)
    {
        for (const std::wstring_view prefix : { std::wstring_view(L"\\\\?\\"), std::wstring_view(L"\\??\\") })
        {
            if (!path.starts_with(prefix))
                continue;
            path.erase(0, prefix.size());
            if (path.starts_with(L"UNC\\"))
                return L"\\" + path.substr(3);
            return path;
        }
        return path;
    }

    // Reference matcher: plain recursion over segments, trying every split for "**". Slow but
    // obviously correct, so it cross-checks the leftmost-placement algorithm.
    std::vector<std::wstring> split_segments(const std::wstring& text)
    {
        std::vector<std::wstring> segments;
        std::size_t start = 0;
        for (;;)
        {
            const std::size_t end = text.find(L'\\', start);
            segments.push_back(text.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start));
            if (end == std::wstring::npos)
                return segments;
            start = end + 1;
        }
    }

    bool reference_segment(const std::wstring& pattern, std::size_t p, const std::wstring& text, std::size_t t)
    {
        if (p == pattern.size())
            return t == text.size();
        if (pattern[p] == L'*')
            return reference_segment(pattern, p + 1, text, t) || (t < text.size() && reference_segment(pattern, p, text, t + 1));
        return t < text.size() && (pattern[p] == L'?' || pattern[p] == text[t]) && reference_segment(pattern, p + 1, text, t + 1);
    }

    bool reference_match(const std::vector<std::wstring>& pattern, std::size_t i,
        const std::vector<std::wstring>& path, std::size_t j)
    {
        if (i == pattern.size())
            return j == path.size();
        if (pattern[i] == L"**")
        {
            for (std::size_t k = j; k <= path.size(); ++k)
            {
                if (reference_match(pattern, i + 1, path, k))
                    return true;
            }
            return false;
        }
        return j < path.size() && reference_segment(pattern[i], 0, path[j], 0) && reference_match(pattern, i + 1, path, j + 1);
    }

    // A pattern whose first segments are "", "", and "?" or "." is written with a "\\?\" or "\\.\"
    // namespace prefix and never matches.
    bool reference_namespace_prefixed(const std::vector<std::wstring>& pattern)
    {
        return (pattern.size() >= 3 && pattern[0].empty() && pattern[1].empty() &&
                   (pattern[2] == L"?" || pattern[2] == L".")) ||
            (pattern.size() >= 2 && pattern[0].empty() && pattern[1] == L"??");
    }

    // A final "**" matches one or more segments: "A\**" is "A\**\*".
    std::vector<std::wstring> with_final_globstar_rule(std::vector<std::wstring> pattern)
    {
        if (!pattern.empty() && pattern.back() == L"**")
            pattern.push_back(L"*");
        return pattern;
    }

    TEST(AppMatchPatternTest, AgreesWithAReferenceMatcherOnEverySmallCaseWithAndWithoutPrefixes)
    {
        const std::vector<std::wstring> pattern_segments{ L"A", L"B", L"*", L"?", L"**", L"***", L"A*", L"A**", L"*B", L"" };
        const std::vector<std::wstring> path_segments{ L"A", L"B", L"AB", L"" };

        std::vector<std::wstring> patterns;
        std::vector<std::wstring> paths;
        const auto build = [](const std::vector<std::wstring>& alphabet, const std::size_t max_segments,
            std::vector<std::wstring>& out)
        {
            std::vector<std::wstring> current{ L"" };
            for (std::size_t length = 1; length <= max_segments; ++length)
            {
                std::vector<std::wstring> next;
                for (const auto& prefix : current)
                {
                    for (const auto& segment : alphabet)
                        next.push_back(length == 1 ? segment : prefix + L"\\" + segment);
                }
                for (const auto& value : next)
                {
                    if (length >= 2)
                        out.push_back(value); // path-form only
                }
                current = std::move(next);
            }
        };
        build(pattern_segments, 4, patterns);
        build(path_segments, 4, paths);

        std::size_t compared = 0;
        std::size_t mismatches = 0;
        for (const auto& pattern : patterns)
        {
            const auto pattern_split = with_final_globstar_rule(split_segments(pattern));
            for (const auto& path : paths)
            {
                std::vector<std::wstring> candidates{
                    path,
                    L"\\\\?\\" + path,
                    L"\\??\\" + path,
                    L"\\\\?\\UNC" + path // no separator: must not be treated as a UNC prefix
                };
                if (path.starts_with(L"\\\\"))
                {
                    candidates.push_back(L"\\\\?\\UNC\\" + path.substr(2));
                    candidates.push_back(L"\\??\\UNC\\" + path.substr(2));
                }
                for (const auto& candidate : candidates)
                {
                    const auto seen = path_seen_by_matcher(candidate);
                    const bool expected = is_path_match_entry(seen) &&
                        !reference_namespace_prefixed(pattern_split) &&
                        reference_match(pattern_split, 0, split_segments(seen), 0);
                    ++compared;
                    if (match_path_pattern(pattern, candidate) != expected && ++mismatches <= 20)
                    {
                        ADD_FAILURE() << "pattern \"" << narrow(pattern) << "\" path \"" << narrow(candidate)
                            << "\" expected " << expected;
                    }
                }
            }
        }
                EXPECT_EQ(mismatches, 0u) << "of " << compared << " comparisons";
        EXPECT_GT(compared, 2000000u);
    }

    TEST(AppMatchPatternTest, AgreesWithAReferenceMatcherOnLongerPseudoRandomCases)
    {
        // Longer patterns put several multi-segment blocks between globstars, which the
        // exhaustive test above is too short to reach. A fixed seed keeps the run reproducible.
        const std::vector<std::wstring> pattern_segments{ L"A", L"B", L"*", L"?", L"**", L"**", L"***", L"A*", L"A**" };
        const std::vector<std::wstring> path_segments{ L"A", L"B", L"AB" };
        std::uint32_t state = 0x2545F491u;
        const auto next = [&state](const std::size_t bound)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            return static_cast<std::size_t>(state % bound);
        };
        const auto random_value = [&](const std::vector<std::wstring>& alphabet, const std::size_t max_segments)
        {
            const std::size_t count = 2 + next(max_segments - 1);
            std::wstring value;
            for (std::size_t i = 0; i < count; ++i)
            {
                if (i != 0)
                    value += L'\\';
                value += alphabet[next(alphabet.size())];
            }
            return value;
        };

        std::size_t mismatches = 0;
        std::size_t matched = 0;
        for (int i = 0; i < 200000; ++i)
        {
            const std::wstring pattern = random_value(pattern_segments, 8);
            const std::wstring path = random_value(path_segments, 9);
            const auto pattern_split = with_final_globstar_rule(split_segments(pattern));
            const bool expected = !reference_namespace_prefixed(pattern_split) &&
                reference_match(pattern_split, 0, split_segments(path), 0);
            matched += expected ? 1 : 0;
            if (match_path_pattern(pattern, path) != expected && ++mismatches <= 20)
            {
                ADD_FAILURE() << "pattern \"" << narrow(pattern) << "\" path \"" << narrow(path)
                    << "\" expected " << expected;
            }
        }
        EXPECT_EQ(mismatches, 0u);
        EXPECT_GT(matched, 1000u) << "the sample must contain matches as well as non-matches";
    }

    static_assert(proxy::match_path_pattern(L"C:\\GAMES\\**", L"C:\\GAMES\\A.EXE"));
    static_assert(!proxy::match_path_pattern(L"C:\\GAMES\\**", L"C:\\GAMESOLD\\A.EXE"));
}
