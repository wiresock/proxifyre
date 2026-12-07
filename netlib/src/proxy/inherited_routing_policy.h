#pragma once

// Rule selection with child-process inheritance ("includeChildren").
//
// A rule with "includeChildren": true also routes the descendants of every process it matches
// directly, at any depth, through its proxy. Inheritance follows process instances, not names:
// a node.exe started by a matched application inherits, another node.exe does not.
//
// Decision order for a socket owner that is eligible at all (not excluded, not ProxiFyre itself,
// not an unresolved owner in limited mode; see owner_eligible_for_match() in
// process_routing_policy.h):
//   1. DIRECT: the first rule, in configuration order, with a non-catch-all entry that matches
//      the owner itself. This is the 2.9.0 matching, so an explicit rule for a helper always
//      wins over the rule of its parent.
//   2. INHERITED: the owner's ancestors are visited nearest first; for each ancestor the rules
//      with includeChildren are tried in configuration order, non-catch-all entries only. The
//      first match wins, so the nearest matched ancestor decides.
//   3. CATCH-ALL: the first rule with the "" entry.
//   4. Otherwise the owner is not proxied.
// Exclusions are not inherited: an excluded owner stays direct (step 0), but an excluded
// ancestor does not stop its children from inheriting a rule of an ancestor further up.
//
// When no rule uses includeChildren the router does not call this code at all; it keeps the
// 2.9.0 first-match loop (select_proxy_port() without ancestors), in which a catch-all decides
// at its position. The two orders differ only for a catch-all rule that is not last, which the
// validator reports (CATCH_ALL_NOT_LAST).
//
// This header is free of Windows types so the decision can be unit tested on any platform (see
// netlib/test/portable).

#include "app_match_pattern.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace proxy
{
    /// An ancestor of a socket owner as the decision sees it (upper-cased name and path).
    struct inheritance_ancestor
    {
        std::uint32_t pid{};
        std::wstring name;
        std::wstring path;  ///< full Win32 path, or empty when unknown (name entries still match)
    };

    /// How a rule was selected for an owner.
    enum class rule_match_kind : std::uint8_t
    {
        none,       ///< no rule: the owner is not proxied
        direct,     ///< an entry matched the owner itself
        inherited,  ///< an entry of an includeChildren rule matched an ancestor
        catch_all   ///< the "" entry
    };

    struct rule_match
    {
        rule_match_kind kind{ rule_match_kind::none };
        std::size_t proxy_id{};
        /// For inherited: the index of the matching ancestor in the list the caller supplied
        /// (0 = parent) and the entry that matched it.
        std::size_t ancestor_index{};
        const std::wstring* entry{ nullptr };
    };

    /// Whether proxy @p proxy_id has includeChildren set.
    [[nodiscard]] inline bool proxy_includes_children(const std::vector<bool>& include_children,
        const std::size_t proxy_id) noexcept
    {
        return proxy_id < include_children.size() && include_children[proxy_id];
    }

    /**
     * @brief Whether inheritance can change any decision: some proxy with includeChildren has a
     *        non-catch-all entry. Only then does the router start process-tree tracking.
     */
    [[nodiscard]] inline bool any_rule_includes_children(const std::multimap<std::size_t, std::wstring>& proxy_to_names,
        const std::vector<bool>& include_children) noexcept
    {
        for (const auto& [proxy_id, entry] : proxy_to_names)
        {
            if (!entry.empty() && proxy_includes_children(include_children, proxy_id))
                return true;
        }
        return false;
    }

    /**
     * @brief Selects the rule for an eligible owner in the order described at the top of this
     *        header.
     *
     * @param name The owner's upper-cased file name.
     * @param path The owner's upper-cased full path.
     * @param ancestors_of (std::vector<inheritance_ancestor>&) -> void; fills the owner's
     *        ancestors, nearest first. Called at most once, and only when no rule matches the
     *        owner directly.
     * @param ancestors Receives the ancestors when they were needed (the result's
     *        ancestor_index refers to it).
     */
    template <class AncestorsOf>
    [[nodiscard]] rule_match select_rule_with_inheritance(
        const std::multimap<std::size_t, std::wstring>& proxy_to_names,
        const std::vector<bool>& include_children,
        const std::wstring_view name,
        const std::wstring_view path,
        AncestorsOf&& ancestors_of,
        std::vector<inheritance_ancestor>& ancestors)
    {
        for (const auto& [proxy_id, entry] : proxy_to_names)
        {
            if (match_app_entry(entry, name, path))
                return { rule_match_kind::direct, proxy_id, 0, &entry };
        }

        if (any_rule_includes_children(proxy_to_names, include_children))
        {
            ancestors_of(ancestors);
            for (std::size_t index = 0; index < ancestors.size(); ++index)
            {
                const auto& ancestor = ancestors[index];
                for (const auto& [proxy_id, entry] : proxy_to_names)
                {
                    if (proxy_includes_children(include_children, proxy_id) &&
                        match_app_entry(entry, ancestor.name, ancestor.path))
                    {
                        return { rule_match_kind::inherited, proxy_id, index, &entry };
                    }
                }
            }
        }

        for (const auto& [proxy_id, entry] : proxy_to_names)
        {
            if (entry.empty())
                return { rule_match_kind::catch_all, proxy_id, 0, &entry };
        }

        return {};
    }
}
