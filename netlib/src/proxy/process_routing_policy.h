#pragma once

#include "app_match_pattern.h"
#include "inherited_routing_policy.h"
#include "../iphelper/owner_row_carry.h"

namespace proxy
{
    /**
     * @brief Returns true when an unresolved process owner must remain direct.
     *
     * Keeping this policy as a small pure function makes the limited-mode safety
     * invariant independently testable without constructing the packet filter or
     * opening the Windows Packet Filter driver.
     */
    [[nodiscard]] constexpr bool should_bypass_unresolved_process(
        const bool bypass_unresolved_processes,
        const bool process_resolved) noexcept
    {
        return bypass_unresolved_processes && !process_resolved;
    }

    static_assert(!should_bypass_unresolved_process(false, false),
        "Normal mode must preserve routing for unresolved owners.");
    static_assert(!should_bypass_unresolved_process(false, true),
        "Normal mode must preserve routing for resolved owners.");
    static_assert(should_bypass_unresolved_process(true, false),
        "Limited mode must keep unresolved-owner traffic direct.");
    static_assert(!should_bypass_unresolved_process(true, true),
        "Limited mode must keep resolved-owner traffic eligible for matching.");

    // ------------------------------------------------------------------------------------------
    // Owner routing decisions used by socks_local_router's packet handlers. They read and update
    // the routing state cached on an iphelper::network_process (declared in process_lookup.h,
    // which the product and test PCHs include first). Like should_bypass_unresolved_process,
    // they are kept here so the decisions can be exercised without the packet filter driver.
    // ------------------------------------------------------------------------------------------

    /// What a packet handler does with an owner's packet.
    enum class proxy_port_action : uint8_t
    {
        none,   ///< not proxied: pass the packet
        proxy,  ///< redirect to the local proxy listener in proxy_port_result::port
        block   ///< matched, but the selected proxy cannot carry it: drop the packet
    };

    struct proxy_port_result
    {
        proxy_port_action action{ proxy_port_action::none };
        uint16_t port{};  // NOLINT(clang-diagnostic-padded)
    };

    /// Transport whose cached owner state (bypass flag, optional proxy port) a decision uses.
    enum class owner_transport : uint8_t { tcp, udp };

    /// Address family of the packet handler making a decision.
    enum class owner_family : uint8_t { ipv4, ipv6 };

    /// The router's application matching configuration (non-owning).
    struct owner_match_rules
    {
        const std::multimap<size_t, std::wstring>& proxy_to_names;  ///< proxy index -> app pattern
        const std::vector<std::wstring>& excluded_list;             ///< upper-cased exclusion entries
        bool bypass_unresolved_processes;                           ///< limited/unelevated mode
        unsigned long current_process_id;                           ///< never matched
        /// includeChildren per proxy index while child-process inheritance is active, or null:
        /// then select_proxy_port() with ancestors behaves exactly like the one without.
        const std::vector<bool>* include_children{ nullptr };
        /// Changes whenever the rules, exclusions, or includeChildren flags change while the
        /// router runs. A rule cached on an owner object under another epoch is ignored, so a
        /// runtime change applies to every connection decided before it (see network_process::selected_rule).
        std::uint32_t decision_epoch{ 0 };
    };

    /// The layout of the 64-bit network_process::selected_rule: the low 32 bits are the rule code
    /// (network_process::rule_unset, rule_none, or rule_proxy_base + proxy index), the high 32
    /// bits the owner_match_rules::decision_epoch it was decided under. The epoch counts the
    /// configuration changes of one router object; wrapping after 2^32 of them would need one
    /// change every few milliseconds for weeks, and the counter is compared in full.
    inline constexpr std::uint64_t selected_rule_code_mask = 0xFFFFFFFFull;
    inline constexpr unsigned selected_rule_epoch_shift = 32;

    /// Whether a stored selected_rule value is a decision (not rule_unset) made under @p epoch.
    [[nodiscard]] inline bool decision_is_current(const std::uint64_t stored, const std::uint32_t epoch) noexcept
    {
        return (stored & selected_rule_code_mask) != 0 && (stored >> selected_rule_epoch_shift) == epoch;
    }

    /// What one configured proxy offers to the transport and address family being routed.
    struct proxy_route_target
    {
        bool transport_supported{};             ///< the proxy carries this transport
        bool family_supported{};                ///< the proxy accepts destinations of this family
        std::optional<uint16_t> listener_port;  ///< local listener for this transport and family
    };

    /**
     * @brief Records the association socks_local_router::associate_process_name_to_proxy makes:
     *        @p proxy_id -> the normalized ('/' becomes '\\', see normalize_app_match_entry())
     *        and upper-cased @p process_name pattern, appended after the patterns already
     *        configured (select_proxy_port() takes the first match).
     *
     * The caller holds the router's configuration lock. The association applies to every owner
     * routed afterwards; an owner object that already cached a bypass decision for a transport
     * keeps it until the next capture replaces it (see route_owner()).
     *
     * @param proxy_count Number of configured proxies; an index at or beyond it is rejected.
     * @return false when @p proxy_id is out of range (nothing is changed).
     * @throws std::bad_alloc from the container insertion.
     */
    [[nodiscard]] inline bool associate_process_name_pattern(std::multimap<size_t, std::wstring>& proxy_to_names,
        const size_t proxy_id, const size_t proxy_count, const std::wstring& process_name)
    {
        if (proxy_id >= proxy_count)
            return false;

        proxy_to_names.emplace(proxy_id,
            iphelper::network_process::to_upper(normalize_app_match_entry(process_name)));
        return true;
    }

    /**
     * @brief Whether an owner may match any application entry at all: it is not an unresolved
     *        owner in limited mode, not the current process, and not excluded.
     *
     * This is the part of match_owner_to_app() that does not depend on the entry, so the
     * child-process inheritance decision (select_proxy_port() with ancestors) applies exactly the
     * same exclusion and limited-mode rules once per owner.
     *
     * @param process The owner to check; its excluded flag is set when an exclusion matches.
     * @param rules The router's exclusion list, limited-mode flag, and current process ID.
     */
    [[nodiscard]] inline bool owner_eligible_for_match(iphelper::network_process& process,
        const owner_match_rules& rules)
    {
        // In explicitly enabled limited/unelevated mode, process attribution is
        // best-effort. Never let an unresolved synthetic owner match either a named
        // application or the empty catch-all pattern; its traffic must remain direct.
        // The flag defaults to false, preserving the existing elevated/service behavior.
        if (should_bypass_unresolved_process(rules.bypass_unresolved_processes, process.resolved))
            return false;

        // Exclude the current process by process ID (not cached since it's a quick check)
        if (process.id == rules.current_process_id)
            return false;

        // Check exclusion list. Excludes use SUBSTRING matching for BOTH name and path forms,
        // except path patterns, which match the whole path (wildcards never occur in a real path,
        // so a substring search for one could never succeed).
        // An exclusion is a safety / bypass rule ("keep this app OUT of the proxy"), so it must
        // be permissive -- matching more processes rather than fewer -- to avoid accidentally
        // routing traffic the user meant to keep direct (a real risk when combined with a ""
        // catch-all proxy). This preserves the pre-v2.3.0 behavior; appName matching stays
        // anchored (where being precise is the safe direction). An empty entry is ignored so it
        // cannot match every process.
        for (const auto& excluded_entry : rules.excluded_list) {
            if (match_exclusion_entry(excluded_entry, process.name, process.path_name)) {
                process.excluded = true;
                return false; // Excluded
            }
        }

        return true;
    }

    /**
     * @brief Matches an application name pattern against the process details with exclusion support.
     *
     * Matching semantics:
     *   - A NAME entry (no path separator) matches the process's bare name ANCHORED to the
     *     whole filename: an exact match, or the entry as the filename stem immediately followed
     *     by '.' (so a short pattern like "NOTE" does not match "EVILNOTE.EXE").
     *   - A PATH PATTERN (contains '\\' and a '*' or '?' wildcard) matches the WHOLE full path
     *     (match_path_pattern() in app_match_pattern.h; "C:\\Games\\**" matches everything
     *     beneath C:\\Games).
     *   - Any other PATH entry (contains '\\') matches as a SUBSTRING against the full path.
     *   - An EMPTY entry ("") is the CATCH-ALL: it matches ANY process not in the exclusion list.
     *   - Exclusion entries match as SUBSTRINGS of the name (or of the full path for path-form
     *     entries), except path patterns, which match the whole full path as above; a process
     *     matching one is marked excluded and never matches.
     * Comparisons are effectively case-insensitive because inputs are already upper-cased by the
     * caller, and entries were normalized when configured ('/' is stored as '\\'). The current
     * process (by PID) never matches, and in limited mode neither does an unresolved owner.
     * The checks other than the entry itself are owner_eligible_for_match(); the entry test is
     * match_app_entry() (app_match_pattern.h).
     *
     * @param app The upper-cased application name or pattern.
     * @param process The owner to check; its excluded flag is set when an exclusion matches.
     * @param rules The router's exclusion list, limited-mode flag, and current process ID.
     * @return true if the process matches @p app and is neither excluded nor the current process.
     */
    [[nodiscard]] inline bool match_owner_to_app(const std::wstring& app, iphelper::network_process& process,
        const owner_match_rules& rules)
    {
        if (!owner_eligible_for_match(process, rules))
            return false;

        // An empty app pattern is the catch-all: match ANY process not excluded above. This
        // restores the long-standing behavior (before matching was anchored) where a substring
        // find("") matched every process, letting an appNames entry of "" act as a default /
        // fallback proxy for all remaining traffic. Non-empty names keep the anchored matching
        // (so a short pattern still can't match an unrelated process).
        if (app.empty())
            return true;

        return match_app_entry(app, process.name, process.path_name);
    }

    /**
     * @brief The routing outcome for the proxy a rule selected, given what that proxy offers.
     *
     * @return none when the proxy does not carry the transport; block when it cannot carry the
     *         family or has no listener; otherwise proxy with the listener port.
     */
    [[nodiscard]] inline proxy_port_result route_to_target(const proxy_route_target& target) noexcept
    {
        if (!target.transport_supported)
            return {};

        if (!target.family_supported)
            return { proxy_port_action::block, 0 };

        if (target.listener_port)
            return { proxy_port_action::proxy, target.listener_port.value() };

        return { proxy_port_action::block, 0 };
    }

    /**
     * @brief Selects the proxy for an owner: the first configured pattern that matches decides.
     *
     * @param target_of size_t proxy index -> proxy_route_target for the transport and family
     *        being routed.
     * @return proxy with the listener port; block when the matched proxy cannot carry the
     *         family or has no listener; none when nothing matches or the matched proxy does
     *         not carry the transport.
     */
    template <class TargetOf>
    [[nodiscard]] proxy_port_result select_proxy_port(const owner_match_rules& rules,
        iphelper::network_process& process, TargetOf&& target_of)
    {
        for (const auto& [proxy_id, process_pattern] : rules.proxy_to_names)
        {
            if (match_owner_to_app(process_pattern, process, rules))
                return route_to_target(target_of(proxy_id));
        }

        return {};
    }

    /**
     * @brief Selects the proxy for an owner with child-process inheritance (see
     *        inherited_routing_policy.h for the decision order).
     *
     * Without an active inheritance configuration (rules.include_children is null) this is the
     * select_proxy_port() above, unchanged. Otherwise the owner's eligibility (limited mode, the
     * current process, exclusions) is checked once, then select_rule_with_inheritance() picks the
     * rule and the selected proxy decides as in the first-match loop. The selected rule is
     * stored in process.selected_rule, so each connection is decided once (see network_process
     * and owner_row_carry.h); the per-packet work after that is route_to_target() for the
     * transport and family. The path
     * without inheritance does not use or set the cache: it is the 2.9.0 first-match loop, whose
     * cost and behavior are unchanged.
     *
     * @param ancestors_of (const network_process&, std::vector<inheritance_ancestor>&) -> void;
     *        called only when no rule matches the owner directly.
     * @param on_inherited (const rule_match&, const inheritance_ancestor&) -> void; called when
     *        an inherited rule was selected, for diagnostics.
     * @param on_chain_broken (const rule_match&, const inheritance_ancestor&) -> void; called
     *        when an excluded ancestor stopped the walk (the ancestor is the excluded one), for
     *        diagnostics. The decision then continues with the catch-all, if any.
     */
    template <class TargetOf, class AncestorsOf, class OnInherited, class OnChainBroken>
    [[nodiscard]] proxy_port_result select_proxy_port(const owner_match_rules& rules,
        iphelper::network_process& process, TargetOf&& target_of, AncestorsOf&& ancestors_of,
        OnInherited&& on_inherited, OnChainBroken&& on_chain_broken)
    {
        if (rules.include_children == nullptr)
            return select_proxy_port(rules, process, std::forward<TargetOf>(target_of));

        using iphelper::network_process;

        // The rule is selected once per connection: later packets, of either transport and
        // family, reuse it, so the ancestry is not walked again, and the decision cannot change
        // mid-stream when the process tree changes. The owner object is replaced by every table
        // capture; process_lookup carries the decision over to the new object while the row is
        // still the same connection (owner_row_carry.h).
        const std::uint64_t epoch = static_cast<std::uint64_t>(rules.decision_epoch) << selected_rule_epoch_shift;
        if (const auto cached = process.selected_rule.load(std::memory_order_acquire);
            decision_is_current(cached, rules.decision_epoch))
        {
            const auto code = cached & selected_rule_code_mask;
            if (code == network_process::rule_none)
                return {};
            return route_to_target(target_of(static_cast<std::size_t>(code - network_process::rule_proxy_base)));
        }

        // The first-match loop evaluates nothing, not even exclusions, without any entry.
        if (rules.proxy_to_names.empty() || !owner_eligible_for_match(process, rules))
        {
            process.selected_rule.store(epoch | network_process::rule_none, std::memory_order_release);
            iphelper::note_row_decision_stored();
            return {};
        }

        std::vector<inheritance_ancestor> ancestors;
        const rule_match match = select_rule_with_inheritance(rules.proxy_to_names, *rules.include_children,
            rules.excluded_list, process.name, process.path_name,
            [&](std::vector<inheritance_ancestor>& out) { ancestors_of(std::as_const(process), out); },
            ancestors);

        // A proxy index too large for the code is simply not cached.
        if (match.kind == rule_match_kind::none)
        {
            process.selected_rule.store(epoch | network_process::rule_none, std::memory_order_release);
            iphelper::note_row_decision_stored();
        }
        else if (match.proxy_id < selected_rule_code_mask - network_process::rule_proxy_base)
        {
            process.selected_rule.store(
                epoch | (static_cast<std::uint64_t>(match.proxy_id) + network_process::rule_proxy_base),
                std::memory_order_release);
            iphelper::note_row_decision_stored();
        }

        if (match.chain_broken && match.ancestor_index < ancestors.size())
            on_chain_broken(match, ancestors[match.ancestor_index]);

        if (match.kind == rule_match_kind::none)
            return {};

        if (match.kind == rule_match_kind::inherited && match.ancestor_index < ancestors.size())
            on_inherited(match, ancestors[match.ancestor_index]);

        return route_to_target(target_of(match.proxy_id));
    }

    /**
     * @brief The inheritance decision made without ancestors, for when the ancestry cannot be
     *        obtained (for example out of memory): a rule that matches the process itself, in
     *        configuration order, then the catch-all. The catch-all keeps its place after the
     *        inheriting rules' direct matches, as in select_proxy_port() with ancestors; the
     *        decision is cached for the connection like any other.
     */
    template <class TargetOf>
    [[nodiscard]] proxy_port_result select_proxy_port_without_ancestors(const owner_match_rules& rules,
        iphelper::network_process& process, TargetOf&& target_of)
    {
        const auto no_ancestors = [](const iphelper::network_process&, std::vector<inheritance_ancestor>&) {};
        const auto ignore = [](const rule_match&, const inheritance_ancestor&) {};
        return select_proxy_port(rules, process, std::forward<TargetOf>(target_of), no_ancestors, ignore, ignore);
    }

    /**
     * @brief The owner-level part of a packet handler's routing decision.
     *
     * An excluded owner, or one already known to bypass this transport, passes without a new
     * selection. Otherwise an IPv4 handler uses the owner's preassigned proxy port for the
     * transport when one is set (the IPv6 handlers do not consult it), and @p select decides.
     * A selection of none marks the owner as bypassing this transport.
     *
     * Each published connection-table row has its own owner object, so the cached state is
     * per connection: it is derived from the owner's identity and the proxy configuration at
     * the time of the decision and stays with that connection until the next capture publishes
     * a new owner object for it. Connections not yet routed are decided against the current
     * configuration.
     *
     * With child-process inheritance the cached exclusion and bypass flags carry the epoch of the
     * decision (selected_rule): a flag set under an older epoch is dropped and the connection is
     * decided again, so a runtime change of the rules applies to these connections as well.
     * Without inheritance the flags stay until the next capture, as in 2.9.0.
     *
     * @param select () -> proxy_port_result, the proxy selection for this transport and family.
     * @param epoch_of () -> std::optional<std::uint32_t>, the current decision epoch while
     *        inheritance is active, else none; called only for an owner with a cached flag.
     * @return none: pass the packet; proxy: redirect to port; block: drop the packet.
     */
    template <owner_transport Transport, owner_family Family, class Select, class EpochOf>
    [[nodiscard]] proxy_port_result route_owner(iphelper::network_process& process, Select&& select,
        EpochOf&& epoch_of)
    {
        auto& bypass = Transport == owner_transport::tcp ? process.bypass_tcp : process.bypass_udp;

        if (process.excluded || bypass)
        {
            // Child-process inheritance records the epoch of every decision it makes. A flag set
            // under an older epoch (or by a decision made before inheritance started) is dropped
            // so the connection is decided again under the current rules. Without inheritance
            // epoch_of() returns none and nothing else is read or written.
            const std::optional<std::uint32_t> epoch = epoch_of();
            if (!epoch || decision_is_current(process.selected_rule.load(std::memory_order_acquire), *epoch))
                return {};
            process.excluded = false;
            process.bypass_tcp = false;
            process.bypass_udp = false;
        }

        if constexpr (Family == owner_family::ipv4)
        {
            const auto& proxy_port = Transport == owner_transport::tcp
                ? process.tcp_proxy_port
                : process.udp_proxy_port;

            if (proxy_port)
                return { proxy_port_action::proxy, proxy_port.value() };
        }

        const proxy_port_result result = select();

        if (result.action == proxy_port_action::none)
            bypass = true;

        return result;
    }

    /// route_owner() for a router that does not use child-process inheritance.
    template <owner_transport Transport, owner_family Family, class Select>
    [[nodiscard]] proxy_port_result route_owner(iphelper::network_process& process, Select&& select)
    {
        return route_owner<Transport, Family>(process, std::forward<Select>(select),
            [] { return std::optional<std::uint32_t>{}; });
    }
}
