#pragma once

// Carrying a connection's routing decision over to the next table capture.
//
// Every capture of the connection table publishes a new owner object for every row, so a
// decision cached on the object (network_process::selected_rule) would be lost on each
// capture, and an open connection could be decided again. carry_row_decisions() copies the
// decision from the replaced table's object to the new one when both describe the same
// connection: the same row key, the same owner process ID, and the same row creation
// timestamp (liCreateTimestamp, which the kernel sets once when the connection or endpoint
// is created). A process that reuses the PID cannot own a row with the same key and
// creation timestamp, so a decision is never carried to another process's connection.
//
// apply_row_decision_carry() is what process_lookup calls. It does not walk the table at
// all until select_proxy_port() has stored at least one inherited decision (the path
// without includeChildren never stores one). Until then a capture is the 2.9.0 O(1) swap.
//
// This header has no Windows dependencies (the row type is a template parameter), so it is
// unit tested with a stub row in netlib/test/portable.

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace iphelper
{
    /// Set when an inheriting select_proxy_port() stores a rule on an owner object. process_lookup
    /// skips the carry until this is true, so a configuration without includeChildren keeps the
    /// 2.9.0 cost of publishing a table (an O(1) swap under the writer lock).
    inline std::atomic<bool> row_decisions_stored{ false };

    /// Decisions copied by apply_row_decision_carry() since the last reset (one service run).
    inline std::atomic<std::uint64_t> row_decisions_carried{ 0 };

    inline void note_row_decision_stored() noexcept
    {
        row_decisions_stored.store(true, std::memory_order_relaxed);
    }

    [[nodiscard]] inline bool any_row_decision_stored() noexcept
    {
        return row_decisions_stored.load(std::memory_order_relaxed);
    }

    /// Clears the "a decision was stored" flag and the carried count (a new tracking run).
    inline void reset_row_decision_carry() noexcept
    {
        row_decisions_stored.store(false, std::memory_order_relaxed);
        row_decisions_carried.store(0, std::memory_order_relaxed);
    }

    /**
     * @brief Copies selected_rule from @p previous to @p fresh for rows that are the same connection.
     *
     * @tparam Table A map from a row key to std::shared_ptr<Row>; Row has id, created, and the
     *         atomic selected_rule (rule_unset when no decision was made).
     * @return The number of decisions carried.
     */
    template <class Table>
    std::size_t carry_row_decisions(Table& fresh, const Table& previous)
    {
        if (previous.empty())
            return 0;

        std::size_t carried = 0;
        for (auto& [key, row] : fresh)
        {
            const auto old = previous.find(key);
            if (old == previous.end() || !old->second || !row)
                continue;
            const auto& before = *old->second;
            if (before.id != row->id || before.created != row->created)
                continue;
            const auto decision = before.selected_rule.load(std::memory_order_acquire);
            if (decision == 0)
                continue; // rule_unset: nothing was decided on the replaced object
            row->selected_rule.store(decision, std::memory_order_release);
            ++carried;
        }
        return carried;
    }

    /// Like carry_row_decisions(), but a no-op (no walk) until a decision has been stored.
    template <class Table>
    std::size_t apply_row_decision_carry(Table& fresh, const Table& previous)
    {
        if (!any_row_decision_stored())
            return 0;
        const auto carried = carry_row_decisions(fresh, previous);
        if (carried != 0)
            row_decisions_carried.fetch_add(carried, std::memory_order_relaxed);
        return carried;
    }
}
