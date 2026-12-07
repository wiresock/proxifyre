#pragma once

// Application path patterns used by process_routing_policy.h to match "appNames" and "excludes"
// entries against an owner's executable path.
//
// Like dns_routing_policy.h, this header is free of Windows, driver, and socket types so the
// matching rules can be unit tested on any platform (see netlib/test/portable). Matching never
// allocates: the router evaluates it while deciding how to route a packet.
//
// Rules:
//   - Every entry is normalized once, when it is configured: '/' becomes '\'.
//   - A PATH PATTERN is an entry containing '\' and at least one '*' or '?' (not counting the
//     '?' of a leading "\\?\" or "\??\" prefix). Neither character can occur in a Windows file name, so
//     no such entry matched anything before patterns were supported. A pattern is matched
//     against the WHOLE executable path (anchored at both ends):
//       '?'  matches one character other than '\';
//       '*'  matches zero or more characters within one path segment;
//       '**' as a whole segment matches zero or more whole segments, so "C:\Games\**" matches
//            every executable beneath C:\Games (but not C:\GamesOld\a.exe), and a leading
//            "**\" matches on any drive or share. At the end of a pattern it matches one or more
//            segments, so "C:\Games\**" does not match a file whose path is "C:\Games" itself.
//            Inside a segment "**" behaves like '*'.
//   - Every other entry keeps its established meaning (anchored file name, path substring, or
//     the "" catch-all); process_routing_policy.h applies those.
// Both sides are expected to be upper-cased already. An owner whose "path" contains no '\' (a
// service resolved by its service tag is named after the service) never matches a pattern.

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>

namespace proxy
{
    /**
     * @brief Normalizes an "appNames" or "excludes" entry as it is configured: every '/' becomes
     *        '\'. Windows reports executable paths with '\', so before this normalization an
     *        entry written with '/' never matched a process.
     */
    [[nodiscard]] inline std::wstring normalize_app_match_entry(std::wstring entry)
    {
        std::ranges::replace(entry, L'/', L'\\');
        return entry;
    }

    /// True when a (normalized) entry is path-form, that is it contains '\'.
    [[nodiscard]] constexpr bool is_path_match_entry(const std::wstring_view entry) noexcept
    {
        return entry.find(L'\\') != std::wstring_view::npos;
    }

    /// Length of a leading Win32 long-path prefix "\\?\" or NT prefix "\??\" (either may continue
    /// "UNC\"), or 0. Its '?' characters are part of the prefix, not wildcards.
    [[nodiscard]] constexpr std::size_t long_path_prefix_length(const std::wstring_view entry) noexcept
    {
        return entry.starts_with(L"\\\\?\\") || entry.starts_with(L"\\??\\") ? 4 : 0;
    }

    /**
     * @brief True when a (normalized) entry is a path pattern: path-form with a '*' or '?'
     *        wildcard. The '?' of a leading "\\?\" or "\??\" prefix is part of the prefix, not a
     *        wildcard, so an entry such as "\\?\UNC\SERVER\SHARE\" keeps matching as a substring,
     *        as it did before patterns were supported.
     */
    [[nodiscard]] constexpr bool is_path_match_pattern(const std::wstring_view entry) noexcept
    {
        return is_path_match_entry(entry) &&
            entry.substr(long_path_prefix_length(entry)).find_first_of(L"*?") != std::wstring_view::npos;
    }

    namespace app_match_detail
    {
        inline constexpr std::size_t npos = std::wstring_view::npos;

        /// Matches one path segment against one pattern segment ('*' and '?'; no separators).
        [[nodiscard]] constexpr bool match_segment(const std::wstring_view pattern, const std::wstring_view text) noexcept
        {
            std::size_t p = 0;
            std::size_t t = 0;
            std::size_t star = npos;
            std::size_t resume = 0;

            while (t < text.size())
            {
                if (p < pattern.size() && pattern[p] == L'*')
                {
                    star = p++;
                    resume = t;
                }
                else if (p < pattern.size() && (pattern[p] == L'?' || pattern[p] == text[t]))
                {
                    ++p;
                    ++t;
                }
                else if (star != npos)
                {
                    p = star + 1;
                    t = ++resume;
                }
                else
                {
                    return false;
                }
            }

            while (p < pattern.size() && pattern[p] == L'*')
                ++p;

            return p == pattern.size();
        }

        /// True when a "**" segment starts at @p at in @p pattern.
        [[nodiscard]] constexpr bool is_globstar_at(const std::wstring_view pattern, const std::size_t at) noexcept
        {
            return at + 2 <= pattern.size()
                && pattern[at] == L'*' && pattern[at + 1] == L'*'
                && (at == 0 || pattern[at - 1] == L'\\')
                && (at + 2 == pattern.size() || pattern[at + 2] == L'\\');
        }

        /// Start of the first "**" segment at or after @p from, or npos.
        [[nodiscard]] constexpr std::size_t find_globstar(const std::wstring_view pattern, std::size_t from) noexcept
        {
            for (; from + 2 <= pattern.size(); ++from)
            {
                if (is_globstar_at(pattern, from))
                    return from;
            }
            return npos;
        }

        /// Start of the last "**" segment, or npos.
        [[nodiscard]] constexpr std::size_t rfind_globstar(const std::wstring_view pattern) noexcept
        {
            for (std::size_t at = pattern.size(); at >= 2; --at)
            {
                if (is_globstar_at(pattern, at - 2))
                    return at - 2;
            }
            return npos;
        }

        /**
         * @brief Matches a block of consecutive pattern segments (no "**") against the path
         *        segments starting at @p at, which must be the start of a path segment.
         * @return The index just past the last matched path segment (a '\' or the end of the
         *         path), or npos when the block does not match there.
         */
        [[nodiscard]] constexpr std::size_t match_block_at(const std::wstring_view block,
            const std::wstring_view path, std::size_t at) noexcept
        {
            std::size_t b = 0;
            for (;;)
            {
                const std::size_t block_end = block.find(L'\\', b);
                const std::size_t path_end = path.find(L'\\', at);
                const std::wstring_view block_segment = block.substr(b,
                    block_end == npos ? npos : block_end - b);
                const std::wstring_view path_segment = path.substr(at,
                    path_end == npos ? npos : path_end - at);

                if (!match_segment(block_segment, path_segment))
                    return npos;

                const std::size_t matched_end = path_end == npos ? path.size() : path_end;
                if (block_end == npos)
                    return matched_end;
                if (path_end == npos)
                    return npos; // the block has more segments than the path
                b = block_end + 1;
                at = path_end + 1;
            }
        }

        /// Start of the segment following the one ending at @p end, or npos at the path's end.
        [[nodiscard]] constexpr std::size_t next_segment(const std::wstring_view path, const std::size_t end) noexcept
        {
            return end >= path.size() ? npos : end + 1;
        }

        /**
         * @brief Matches a pattern against a path that has no "\\?\" prefix. The pattern is
         *        split at its "**" segments into blocks of fixed-length segment sequences: the
         *        first block must match at the start of the path, the last block at its end, and
         *        every other block at the leftmost position after the previous one. Leftmost
         *        placement is optimal because each block spans a fixed number of segments and the
         *        gaps between blocks are unbounded, so the cost stays linear in the number of path
         *        segments times the pattern length.
         */
        [[nodiscard]] constexpr bool match_unprefixed(const std::wstring_view pattern, const std::wstring_view path) noexcept
        {
            if (pattern.empty() || !is_path_match_entry(path))
                return false;

            const std::size_t first_globstar = find_globstar(pattern, 0);
            if (first_globstar == npos)
                return match_block_at(pattern, path, 0) == path.size();

            // The first block must match at the start of the path.
            std::size_t position = 0;
            if (first_globstar > 0)
            {
                const std::size_t end = match_block_at(pattern.substr(0, first_globstar - 1), path, 0);
                if (end == npos)
                    return false;
                position = next_segment(path, end);
            }

            // The last block must match the path's last segments.
            const std::size_t last_globstar = rfind_globstar(pattern);
            std::size_t suffix_start = npos;
            if (last_globstar + 2 < pattern.size())
            {
                const std::wstring_view last_block = pattern.substr(last_globstar + 3);
                const std::size_t segments = static_cast<std::size_t>(std::ranges::count(last_block, L'\\')) + 1;

                // Start of the path's last `segments` segments.
                std::size_t start = path.size();
                for (std::size_t found = 0; found < segments; ++found)
                {
                    const std::size_t separator = start == 0 ? npos : path.rfind(L'\\', start - 1);
                    if (found + 1 == segments)
                    {
                        start = separator == npos ? 0 : separator + 1;
                        break;
                    }
                    if (separator == npos)
                        return false; // fewer path segments than the last block needs
                    start = separator;
                }

                if (position == npos || start < position)
                    return false; // the last block would overlap the first one
                if (match_block_at(last_block, path, start) != path.size())
                    return false;
                suffix_start = start;
            }

            // Every middle block goes at its leftmost position before the last block. Leftmost
            // placement also leaves the most path for a final "**", which must match at least one
            // segment ("C:\Games\**" is everything beneath C:\Games, not C:\Games itself).
            std::size_t globstar = first_globstar;
            while (globstar != last_globstar)
            {
                const std::size_t next = find_globstar(pattern, globstar + 3);
                const std::size_t block_start = globstar + 3;
                globstar = next;
                if (next <= block_start)
                    continue; // "**\**": no block in between

                const std::wstring_view block = pattern.substr(block_start, next - 1 - block_start);
                bool placed = false;
                for (std::size_t candidate = position; candidate != npos;)
                {
                    if (suffix_start != npos && candidate >= suffix_start)
                        break;
                    const std::size_t end = match_block_at(block, path, candidate);
                    if (end != npos && (suffix_start == npos || end < suffix_start))
                    {
                        position = next_segment(path, end);
                        placed = true;
                        break;
                    }
                    const std::size_t separator = path.find(L'\\', candidate);
                    candidate = separator == npos ? npos : separator + 1;
                }
                if (!placed)
                    return false;
            }

            return suffix_start != npos || position != npos;
        }

        /**
         * @brief Matches a pattern against "\\" followed by @p rest, where @p rest is the part of
         *        a "\\?\UNC\server\share..." path after "\\?\UNC", so it reads "\server\share...".
         *        The full path "\\server\share..." is the empty segment followed by @p rest, so
         *        the pattern's first segment is matched against that empty segment here and the
         *        remainder against @p rest without copying the path.
         */
        [[nodiscard]] constexpr bool match_unc_rest(const std::wstring_view pattern, const std::wstring_view rest) noexcept
        {
            const std::size_t separator = pattern.find(L'\\');
            if (separator == npos)
                return is_globstar_at(pattern, 0); // a single segment matches only via "**"

            const std::wstring_view remainder = pattern.substr(separator + 1);
            if (is_globstar_at(pattern, 0))
            {
                // "**" covers the empty segment and possibly more, or nothing at all.
                return match_unprefixed(pattern, rest) || match_unc_rest(remainder, rest);
            }
            return match_segment(pattern.substr(0, separator), {}) && match_unprefixed(remainder, rest);
        }
    }

    /**
     * @brief True when a pattern starts with a "\\?", "\\.", or "\??" namespace segment
     *        ("\\?\C:\...", "\\.\C:\...", "\??\C:\..."). Paths are matched without such a prefix,
     *        so the pattern never matches, and the validator reports it as not anchored. Without
     *        this rule the '?' would match a one-character server name.
     */
    [[nodiscard]] constexpr bool has_namespace_prefix(const std::wstring_view pattern) noexcept
    {
        if (pattern.size() < 3 || pattern[0] != L'\\' || (pattern.size() > 3 && pattern[3] != L'\\'))
            return false;
        return (pattern[1] == L'\\' && (pattern[2] == L'?' || pattern[2] == L'.')) ||
            (pattern[1] == L'?' && pattern[2] == L'?');
    }

    /**
     * @brief Matches a normalized, upper-cased path pattern against an upper-cased executable
     *        path (see the rules at the top of this header).
     *
     * A "\\?\" (Win32) or "\??\" (NT) path prefix is ignored, and a "\\?\UNC\server\..." or
     * "\??\UNC\server\..." path is matched as "\\server\...". A pattern with a namespace prefix
     * never matches (has_namespace_prefix()).
     */
    [[nodiscard]] constexpr bool match_path_pattern(const std::wstring_view pattern, std::wstring_view path) noexcept
    {
        if (has_namespace_prefix(pattern))
            return false;
        if (const std::size_t prefix = long_path_prefix_length(path); prefix != 0)
        {
            path.remove_prefix(prefix);
            constexpr std::wstring_view unc = L"UNC";
            if (path.starts_with(unc) && path.size() > unc.size() && path[unc.size()] == L'\\')
                return app_match_detail::match_unc_rest(pattern, path.substr(unc.size()));
        }
        return app_match_detail::match_unprefixed(pattern, path);
    }

    /**
     * @brief Matches one configured, normalized, upper-cased "appNames" entry against an
     *        upper-cased executable file name and full path, without exclusions or the catch-all.
     *
     * This is the entry test of match_owner_to_app() (process_routing_policy.h), which applies
     * the exclusion list, limited mode, and the catch-all around it. The ancestor matching of
     * child-process inheritance (inherited_routing_policy.h) uses the same test, so an entry
     * means the same thing for a socket owner and for its ancestors:
     *   - an empty entry never matches here (the catch-all is handled by the callers);
     *   - a path pattern matches the whole path (match_path_pattern());
     *   - another entry containing '\' matches as a substring of the path;
     *   - a name entry matches the file name exactly, or as the stem followed by '.', so "NOTE"
     *     matches "NOTE.EXE" but not "EVILNOTE.EXE".
     */
    [[nodiscard]] constexpr bool match_app_entry(const std::wstring_view entry, const std::wstring_view name,
        const std::wstring_view path) noexcept
    {
        if (entry.empty())
            return false;

        if (is_path_match_pattern(entry))
            return match_path_pattern(entry, path);

        if (entry.find_first_of(L"\\/") != std::wstring_view::npos)
            return path.find(entry) != std::wstring_view::npos;

        if (name == entry)
            return true;
        return name.size() > entry.size()
            && name.substr(0, entry.size()) == entry
            && name[entry.size()] == L'.';
    }

    /**
     * @brief Whether one upper-cased exclusion entry matches a process with the given upper-cased
     *        file name and full path.
     *
     * Exclusions are permissive on purpose (see owner_eligible_for_match() in
     * process_routing_policy.h): a path pattern must match the whole path, any other entry with a
     * separator matches as a substring of the path, and a name entry matches as a substring of the
     * file name ("CHROME" also excludes "CHROME_PROXY.EXE"). An empty entry never matches. A
     * process whose path is unknown (empty) can only be excluded by a name entry.
     *
     * The socket owner and, for child-process inheritance, each ancestor are tested with this
     * same function, so an exclusion means the same thing in both places.
     */
    [[nodiscard]] constexpr bool match_exclusion_entry(const std::wstring_view entry, const std::wstring_view name,
        const std::wstring_view path) noexcept
    {
        if (entry.empty())
            return false;

        if (is_path_match_pattern(entry))
            return match_path_pattern(entry, path);

        if (entry.find_first_of(L"\\/") != std::wstring_view::npos)
            return path.find(entry) != std::wstring_view::npos;

        return name.find(entry) != std::wstring_view::npos;
    }
}
