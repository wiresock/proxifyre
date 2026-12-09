#pragma once

// Rule selection with child-process inheritance ("includeChildren").
//
// A rule with "includeChildren": true also routes the descendants of every process it routes
// directly (the process is routed by that rule, as the first rule with a matching non-catch-all
// entry, after exclusions), up to process_tree::limits::max_depth process levels, through its
// proxy. Inheritance follows process instances, not names: a node.exe started by a matched
// application inherits, another node.exe does not.
//
// Decision order for a socket owner that is eligible at all (not excluded, not ProxiFyre itself,
// not an unresolved owner in limited mode; see owner_eligible_for_match() in
// process_routing_policy.h):
//   1. DIRECT: the first rule, in configuration order, with a non-catch-all entry that matches
//      the owner itself. This is the 2.9.0 matching, so an explicit rule for a helper always
//      wins over the rule of its parent.
//   2. INHERITED: the owner's ancestors are visited nearest first. Each ancestor is first tested
//      against the exclusion list (the same test as for the owner, match_exclusion_entry()); an
//      excluded ancestor BREAKS THE CHAIN: the walk stops there and nothing further up is
//      inherited, and the excluded ancestor itself does not inherit either. Otherwise the rule
//      that routes the ancestor directly is found as for an owner: the first rule, in
//      configuration order, with a non-catch-all entry that matches it. Only if that rule has
//      includeChildren does it pass the descendants on, and the nearest such ancestor decides.
//      An ancestor routed by a rule without includeChildren, or by no rule, passes nothing on and
//      the walk CONTINUES with the next, farther ancestor, as for an ancestor no rule matches. A
//      later includeChildren rule that also matches that ancestor does not take its children: it
//      is shadowed for that process, as the validator reports for the process itself.
//   3. CATCH-ALL: the first rule with the "" entry. It also applies after a broken chain: the
//      owner itself is not excluded, so it is an ordinary unmatched process, and breaking the
//      chain only removes inheritance. Without a catch-all rule the owner is not proxied.
//   4. Otherwise the owner is not proxied.
// An exclusion that matches the owner itself still wins first (step 0, owner_eligible_for_match()).
// The catch-all always acts last while inheritance is active, even when it is not the last rule.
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
        /// An excluded ancestor stopped the walk before any rule inherited (kind is then
        /// catch_all or none); ancestor_index is that ancestor.
        bool chain_broken{ false };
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
     * @param excluded_list The upper-cased exclusion entries; an ancestor matching one breaks the
     *        inheritance chain.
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
        const std::vector<std::wstring>& excluded_list,
        const std::wstring_view name,
        const std::wstring_view path,
        AncestorsOf&& ancestors_of,
        std::vector<inheritance_ancestor>& ancestors)
    {
        for (const auto& [proxy_id, entry] : proxy_to_names)
        {
            if (match_app_entry(entry, name, path))
                return { rule_match_kind::direct, proxy_id, 0, &entry, false };
        }

        bool chain_broken = false;
        std::size_t broken_at = 0;
        if (any_rule_includes_children(proxy_to_names, include_children))
        {
            ancestors_of(ancestors);
            for (std::size_t index = 0; index < ancestors.size(); ++index)
            {
                const auto& ancestor = ancestors[index];
                for (const auto& excluded_entry : excluded_list)
                {
                    if (match_exclusion_entry(excluded_entry, ancestor.name, ancestor.path))
                    {
                        chain_broken = true;
                        broken_at = index;
                        break;
                    }
                }
                if (chain_broken)
                    break;

                // The first rule that matches the ancestor routes it (as it would route the ancestor
                // as a socket owner); only that rule can pass the ancestor's children on.
                for (const auto& [proxy_id, entry] : proxy_to_names)
                {
                    if (!match_app_entry(entry, ancestor.name, ancestor.path))
                        continue;
                    if (proxy_includes_children(include_children, proxy_id))
                        return { rule_match_kind::inherited, proxy_id, index, &entry, false };
                    break; // routed by a rule without includeChildren: look at the farther ancestors
                }
            }
        }

        for (const auto& [proxy_id, entry] : proxy_to_names)
        {
            if (entry.empty())
                return { rule_match_kind::catch_all, proxy_id, broken_at, &entry, chain_broken };
        }

        return { rule_match_kind::none, 0, broken_at, nullptr, chain_broken };
    }
}
