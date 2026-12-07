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
// This header has no Windows dependencies (the row type is a template parameter), so it is
// unit tested with a stub row in netlib/test/portable.

#include <cstddef>
#include <cstdint>

namespace iphelper
{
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
}
