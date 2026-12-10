#pragma once

// Process tree for child-process inheritance ("includeChildren" rules).
//
// The tree records which process started which, keyed by (process ID, creation time), so that a
// socket owner can be traced back to the application that started it even when the processes in
// between have already exited (a launcher, or a "pwsh -> cmd -> node" chain of wrappers).
// process_tree_tracker (process_tree_tracker.h) fills it from a process snapshot, from the
// Microsoft-Windows-Kernel-Process ETW provider, and from synchronous queries; the router walks
// it only for owners that no rule matches directly.
//
// This header is free of Windows types so the tree can be unit tested on any platform (see
// netlib/test/portable). It is not synchronized: the tracker serializes access.
//
// Identity and PID reuse:
//   - Windows reuses process IDs. A process keeps the ID of its parent after the parent exits,
//     and that ID can then be given to an unrelated process. A node is therefore identified by
//     (PID, creation time), and several generations of one PID are kept.
//   - A parent candidate is accepted only if it was created no later than the child and, when its
//     exit time is known, did not exit before the child was created. Otherwise the parent is
//     reported as reused and the walk stops (the owner gets no inherited rule; the catch-all
//     rule, if any, applies).
//   - A creation time of 0 means unknown; a node with an unknown creation time is never accepted
//     as a parent, and a walk from one stops at once.
//
// Tombstones: an exited process stays in the tree for limits::tombstone_ttl so that late
// children still resolve their ancestry. After that it is removed only when no node in the tree
// (live, or a tombstone that is itself still kept) has it as its validated parent: a running
// descendant therefore keeps its whole ancestry, up to limits::max_depth levels and for as long as it runs while
// tracking keeps running, even
// when the processes in between, or the matched application itself, exited long ago. A kept
// tombstone is checked again every tombstone_ttl, so a chain drains once its last live
// descendant has exited.
//
// Bounds: the tree holds at most limits::max_nodes nodes. When it is full, the oldest tombstone
// that no node references is evicted first; only if every tombstone it looks at is referenced is
// a referenced one evicted (counted as evicted_referenced_tombstones, because a descendant loses
// part of its ancestry). The tombstone a new process takes as its parent is never evicted to make
// room for that process. A new process is dropped only when no other tombstone is left
// (dropped_starts). Live nodes whose exit was never reported (lost ETW events) are reclaimed by
// mark_absent_exited() from a periodic process snapshot.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace iphelper
{
    /// A started process as one of the tree's sources reports it.
    struct process_start_record
    {
        std::uint32_t pid{};
        std::uint64_t create_time{};  ///< FILETIME ticks (100 ns since 1601); 0 = unknown
        std::uint32_t parent_pid{};
        std::wstring name;            ///< executable file name, upper-cased by the caller
        std::wstring path;            ///< full Win32 path, upper-cased by the caller; empty = unknown
        /// The process was found by a query but its parent ID could not be read (parent_pid is
        /// then 0 without meaning "no parent"). The node is recorded as "start not seen": a walk
        /// that reaches it stops with start_unknown, so the owner is not cached as a root until
        /// the process's own start (the ETW event, or a snapshot) fills the parent in.
        bool parent_unreadable{};
    };

    /// One ancestor of a process, nearest first in process_ancestry::ancestors.
    struct process_ancestor
    {
        std::uint32_t pid{};
        std::uint64_t create_time{};
        std::wstring name;
        std::wstring path;
        bool exited{};
        /// FILETIME ticks of the exit; 0 while live, or when the exit was learned without a time
        /// (a lost ProcessStop found by a snapshot, or a newer generation of the ID recorded first).
        std::uint64_t exit_time{};
        /// No newer generation of the PID was in the tree when the walk took this ancestor.
        bool newest{};
    };

    /// Why an ancestry walk stopped.
    enum class ancestry_stop : std::uint8_t
    {
        root,            ///< reached a process without a parent (PID 0 or 4, or parent ID 0)
        owner_unknown,   ///< the process itself is not in the tree
        parent_unknown,  ///< the parent ID is not in the tree (see process_ancestry::missing_parent_pid)
        pid_reuse,       ///< the parent ID now belongs to a process created after the child
        unknown_time,    ///< a creation time is unknown, so the parent cannot be validated
        depth_limit,     ///< limits::max_depth ancestors were collected
        cycle,           ///< a node was reached twice
        /// a process whose exit was recorded before its start (ETW does not order events), so
        /// its parent is not known yet; the late start fills it in
        start_unknown
    };

    /// The result of process_tree::ancestors_of().
    struct process_ancestry
    {
        std::vector<process_ancestor> ancestors;  ///< nearest first; the process itself is not included
        ancestry_stop stop{ ancestry_stop::owner_unknown };
        /// The creation time of the process the walk started from (0 when it is not in the tree).
        std::uint64_t owner_create_time{};
        /// For parent_unknown and pid_reuse: the parent's PID and the creation time of its child
        /// (the last node reached), so a caller can look the parent up and validate it. For
        /// pid_reuse the tree has generations of that ID, but none that can be the parent: the
        /// real parent may be a newer holder of the ID whose ProcessStart is still in flight.
        std::uint32_t missing_parent_pid{};
        std::uint64_t missing_parent_child_create_time{};
        /// For start_unknown: the node the walk stopped on (the process itself or an ancestor) is
        /// still running. Its start can still be recorded (the ETW event, a snapshot, or a query
        /// that reads its parent), so the answer is provisional; for an exited node it is final
        /// once the settle time has passed.
        bool stop_node_live{};
    };

    /**
     * @brief Whether an ancestry answer may be remembered for the life of its owner.
     *
     * An unknown owner is never remembered. An answer that stopped at a parent that is not in the
     * tree, at a reused parent ID, or at a node whose start was not seen can still change while
     * the owner is young, because a start event may be in flight, so it is remembered only once
     * the owner is older than the settle time. A start_unknown stop on a node that is still
     * running is not remembered at all: a failed parent read records such a node, and the
     * process's start, a snapshot or a later query fills the parent in at any time, which a
     * remembered answer would never see.
     *
     * @param owner_settled The owner is older than the settle time.
     */
    [[nodiscard]] inline bool ancestry_is_memoizable(const process_ancestry& ancestry, const bool owner_settled) noexcept
    {
        switch (ancestry.stop)
        {
        case ancestry_stop::owner_unknown:
            return false;
        case ancestry_stop::start_unknown:
            return owner_settled && !ancestry.stop_node_live;
        case ancestry_stop::parent_unknown:
        case ancestry_stop::pid_reuse:
            return owner_settled;
        default:
            return true;
        }
    }

    /// Maps an NT device name (for example "\DEVICE\HARDDISKVOLUME3") to its drive ("C:").
    struct device_drive_mapping
    {
        std::wstring device;  ///< upper-cased, without a trailing '\'
        std::wstring drive;   ///< "C:"
    };

    /**
     * @brief Converts an upper-cased NT image path, as the Kernel-Process provider reports it, to
     *        the Win32 form QueryFullProcessImageNameW returns, or returns an empty string.
     *
     *   - "\??\C:\X" becomes "C:\X" and "\??\UNC\SERVER\X" becomes "\\SERVER\X";
     *   - "\DEVICE\MUP\SERVER\X" becomes "\\SERVER\X", also for a mapped network drive, whose
     *     path has redirector components ("\DEVICE\MUP\;LANMANREDIRECTOR\;Z:...\SERVER\X" or
     *     "\DEVICE\LANMANREDIRECTOR\;Z:...\SERVER\X"): the drive letter is not used;
     *   - a path below a mapped device becomes the drive followed by the rest of the path
     *     (the longest matching device wins);
     *   - a path already in Win32 form ("C:\X" or "\\SERVER\X") is returned unchanged.
     */
    [[nodiscard]] inline std::wstring nt_path_to_win32(const std::wstring_view nt_path,
        const std::vector<device_drive_mapping>& devices)
    {
        constexpr std::wstring_view dos_devices = L"\\??\\";
        constexpr std::wstring_view unc = L"UNC\\";
        constexpr std::wstring_view mup = L"\\DEVICE\\MUP\\";
        constexpr std::wstring_view lanman = L"\\DEVICE\\LANMANREDIRECTOR\\";

        if (nt_path.size() >= 3 && nt_path[1] == L':' && nt_path[2] == L'\\')
            return std::wstring(nt_path);
        if (nt_path.size() > 2 && nt_path[0] == L'\\' && nt_path[1] == L'\\')
            return std::wstring(nt_path);

        if (nt_path.starts_with(dos_devices))
        {
            const auto rest = nt_path.substr(dos_devices.size());
            if (rest.starts_with(unc) && rest.size() > unc.size())
                return L"\\\\" + std::wstring(rest.substr(unc.size()));
            if (rest.size() >= 3 && rest[1] == L':' && rest[2] == L'\\')
                return std::wstring(rest);
            return {};
        }

        // Network redirectors. A mapped drive's files are reported below a component that names
        // the redirector and the drive's logon session, for example
        // "\DEVICE\MUP\;LANMANREDIRECTOR\;Z:000000000001A2B3\SERVER\SHARE\X" or
        // "\DEVICE\LANMANREDIRECTOR\;Z:000000000001A2B3\SERVER\SHARE\X". Drive letters are per
        // logon session and are not visible to the service, so such a path becomes its UNC form
        // "\\SERVER\SHARE\X", the form a path entry for a network program should use.
        for (const std::wstring_view redirector : { mup, lanman })
        {
            if (!nt_path.starts_with(redirector))
                continue;
            auto rest = nt_path.substr(redirector.size());
            while (!rest.empty() && rest.front() == L';')
            {
                const auto separator = rest.find(L'\\');
                if (separator == std::wstring_view::npos)
                    return {};
                rest = rest.substr(separator + 1);
            }
            if (rest.empty())
                return {};
            return L"\\\\" + std::wstring(rest);
        }

        const device_drive_mapping* best = nullptr;
        for (const auto& mapping : devices)
        {
            if (mapping.device.empty() || mapping.drive.empty())
                continue;
            if (nt_path.size() > mapping.device.size() && nt_path.starts_with(mapping.device) &&
                nt_path[mapping.device.size()] == L'\\' &&
                (best == nullptr || mapping.device.size() > best->device.size()))
            {
                best = &mapping;
            }
        }
        if (best == nullptr)
            return {};
        return best->drive + std::wstring(nt_path.substr(best->device.size()));
    }

    /// The file name of a path (the text after the last '\' or '/').
    [[nodiscard]] inline std::wstring_view file_name_of(const std::wstring_view path) noexcept
    {
        const auto slash = path.find_last_of(L"\\/");
        return slash == std::wstring_view::npos ? path : path.substr(slash + 1);
    }

    class process_tree
    {
    public:
        using clock = std::chrono::steady_clock;

        struct limits
        {
            /// How long an exited process is kept at least; afterwards only while a node of the
            /// tree has it as its parent.
            clock::duration tombstone_ttl{ std::chrono::minutes(10) };
            /// Upper bound of live processes and tombstones together.
            std::size_t max_nodes{ 65536 };
            /// Upper bound of the ancestors one walk collects (256 process levels).
            std::size_t max_depth{ 256 };
        };

        struct statistics
        {
            std::size_t nodes{};
            std::size_t tombstones{};
            /// Tombstones the last expire() kept past their TTL because a descendant references them.
            std::size_t kept_tombstones{};
            std::uint64_t evicted_tombstones{};             ///< tombstones removed early because the tree was full
            std::uint64_t evicted_referenced_tombstones{};  ///< of those, tombstones a descendant still referenced
            std::uint64_t dropped_starts{};                 ///< starts not recorded because the tree was full of live processes
            std::uint64_t absent_exits{};                   ///< live nodes marked exited by mark_absent_exited()
            std::uint64_t unknown_time_removed{};           ///< generations without a creation time replaced by a known one
            std::size_t child_links{};                      ///< parent->child links; one per node recorded with a parent ID

            friend bool operator==(const statistics&, const statistics&) = default;
        };

        process_tree() = default;
        explicit process_tree(const limits& limits) : limits_(limits) {}

        [[nodiscard]] const limits& configured_limits() const noexcept { return limits_; }

        /**
         * @brief Records a started process.
         *
         * Recording the same (PID, creation time) again is harmless: the existing node keeps its
         * exited state (an exit may be reported before a snapshot that still listed the
         * process), and only fields it does not know yet are filled in. Older generations of the
         * PID that are still marked live have exited (their ID was reused), so they become
         * tombstones. A record with a known creation time also replaces the PID's generations
         * without one (a snapshot entry whose process could not be opened): such a node can
         * never be validated as anyone's parent, and the PID now has a known holder.
         */
        void record_start(const process_start_record& record, const clock::time_point now)
        {
            if (const auto it = by_pid_.find(record.pid); it != by_pid_.end())
            {
                if (auto* existing = find_generation(it->second, record.create_time))
                {
                    if (existing->parent_pid == 0 && record.parent_pid != 0)
                    {
                        existing->parent_pid = record.parent_pid;
                        add_child_link(record.parent_pid, record.pid, record.create_time);
                    }
                    if (existing->name.empty())
                        existing->name = record.name;
                    if (existing->path.empty())
                        existing->path = record.path;
                    if (!record.parent_unreadable)
                        existing->start_seen = true;
                    return;
                }

                // A record without a creation time (a process the snapshot could not open) adds
                // nothing when a live generation with a known creation time exists.
                if (record.create_time == 0 &&
                    std::any_of(it->second.begin(), it->second.end(),
                        [](const node& n) { return !n.exited && n.create_time != 0; }))
                    return;

                if (record.create_time != 0)
                {
                    for (auto& older : it->second)
                    {
                        if (!older.exited && older.create_time != 0 && older.create_time < record.create_time)
                            mark_exited(record.pid, older, 0, now);
                    }
                    remove_unknown_time_generations(record.pid);
                }
            }

            // Eviction may erase any PID's entry, so the generations are looked up afterwards. The
            // tombstone the new process will take as its parent is not referenced by anything yet
            // (the child's link is added below), so it is protected explicitly: evicting it would
            // cut the new process off from its ancestry at once.
            if (node_count_ >= limits_.max_nodes && !evict_one_tombstone(parent_key_of(record)))
            {
                ++dropped_starts_;
                if (const auto empty = by_pid_.find(record.pid); empty != by_pid_.end() && empty->second.empty())
                    by_pid_.erase(empty);
                return;
            }

            node added;
            added.create_time = record.create_time;
            added.parent_pid = record.parent_pid;
            added.name = record.name;
            added.path = record.path;
            added.recorded_at = now;
            added.start_seen = !record.parent_unreadable;
            auto& generations = by_pid_[record.pid];
            const auto position = std::upper_bound(generations.begin(), generations.end(), record.create_time,
                [](const std::uint64_t time, const node& n) { return time < n.create_time; });
            const auto inserted = generations.insert(position, std::move(added));
            ++node_count_;
            if (record.parent_pid != 0)
                add_child_link(record.parent_pid, record.pid, record.create_time);

            // A late start of an older holder of the ID (events are not ordered): one ID has one
            // holder at a time, so it exited before the newer generation was created. Its exit
            // time is unknown; as a tombstone it expires like any other.
            if (record.create_time != 0 && std::next(inserted) != generations.end())
                mark_exited(record.pid, *inserted, 0, now);
        }

        /**
         * @brief Records that a process exited.
         *
         * @param create_time The process's creation time, or 0 for the newest live generation of
         *        @p pid. An exit of an unknown process with a known creation time is kept as a
         *        tombstone, so a snapshot taken before the exit cannot later revive it.
         * @param exit_time FILETIME ticks of the exit, or 0 when unknown.
         */
        void record_exit(const std::uint32_t pid, const std::uint64_t create_time, const std::uint64_t exit_time,
            const clock::time_point now)
        {
            node* target = find_exit_target(pid, create_time);
            if (target == nullptr)
            {
                if (create_time == 0)
                    return;
                record_start(process_start_record{ pid, create_time, 0, {}, {} }, now);
                target = find_exit_target(pid, create_time);
                if (target == nullptr)
                    return; // dropped: the tree is full of live processes
                // A stand-in without parent or name until the start arrives: a walk that reaches
                // it stops with start_unknown instead of taking it as a root.
                target->start_seen = false;
            }

            if (target->exited)
            {
                if (target->exit_time == 0)
                    target->exit_time = exit_time;
                return;
            }
            mark_exited(pid, *target, exit_time, now);
        }

        /**
         * @brief Removes the tombstones older than limits::tombstone_ttl that no node references
         *        as its parent. Referenced ones are kept and checked again one TTL later.
         */
        void expire(const clock::time_point now)
        {
            // Collect the due entries first: re-queued ones are stamped @p now, which with a TTL of
            // 0 would be due again at once.
            std::vector<std::pair<std::uint32_t, std::uint64_t>> due;
            while (!tombstones_.empty() && tombstones_.begin()->first + limits_.tombstone_ttl <= now)
            {
                due.push_back(tombstones_.begin()->second);
                if (auto* n = find_mutable(due.back().first, due.back().second))
                    n->queued = false;
                tombstones_.erase(tombstones_.begin());
            }

            for (const auto& key : due)
            {
                auto* n = find_mutable(key.first, key.second);
                if (n == nullptr || !n->exited || n->queued)
                    continue; // already released by the cascade of a descendant, or re-queued
                if (is_referenced(key.first, key.second))
                {
                    n->queue_pos = tombstones_.emplace(now, key);
                    n->queued = true;
                }
                else
                {
                    release_tombstone(key.first, key.second, now);
                }
            }

            const auto kept = tombstones_.equal_range(now);
            kept_tombstones_ = static_cast<std::size_t>(std::distance(kept.first, kept.second));
        }

        /**
         * @brief Marks as exited every live node whose PID is missing from a process snapshot,
         *        for exits whose ProcessStop event was lost.
         *
         * Only nodes recorded before @p snapshot_taken are considered, so a process that started
         * after the snapshot was taken and is already recorded is not mistaken for an exited one.
         * The exit time stays unknown (0), which keeps the node usable as the parent of children
         * created before it exited.
         *
         * @param running The process IDs the snapshot listed.
         * @return The number of nodes marked exited.
         */
        std::size_t mark_absent_exited(const std::unordered_set<std::uint32_t>& running,
            const clock::time_point snapshot_taken, const clock::time_point now)
        {
            std::size_t marked = 0;
            for (auto& [pid, generations] : by_pid_)
            {
                if (pid == 0 || pid == system_pid || running.contains(pid))
                    continue;
                for (auto& n : generations)
                {
                    if (!n.exited && n.recorded_at < snapshot_taken)
                    {
                        mark_exited(pid, n, 0, now);
                        ++marked;
                    }
                }
            }
            absent_exits_ += marked;
            return marked;
        }

        /// The creation time of the newest generation (live or exited) of @p pid, if any.
        [[nodiscard]] std::optional<std::uint64_t> newest_create_time(const std::uint32_t pid) const
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end() || it->second.empty())
                return std::nullopt;
            return it->second.back().create_time;
        }

        /// The state of the newest generation of a PID.
        enum class pid_state : std::uint8_t
        {
            unknown,  ///< no generation
            live,     ///< the newest generation has not exited
            exited    ///< the newest generation has exited: a process using the ID now is a new one
        };

        [[nodiscard]] pid_state newest_state(const std::uint32_t pid) const
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end() || it->second.empty())
                return pid_state::unknown;
            return it->second.back().exited ? pid_state::exited : pid_state::live;
        }

        /**
         * @brief The creation time of the newest generation of @p pid when that generation exited
         *        no longer than @p max_age before @p now, or none.
         *
         * A socket row can outlive its process for a moment. When no process holds the ID any
         * more, the newest recorded generation is the likely owner of such a row, provided its
         * exit is recent: an exit recorded long ago says nothing about who owned the row.
         */
        [[nodiscard]] std::optional<std::uint64_t> recently_exited_create_time(const std::uint32_t pid,
            const clock::time_point now, const clock::duration max_age) const
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end() || it->second.empty())
                return std::nullopt;
            const node& newest = it->second.back();
            if (!newest.exited || newest.create_time == 0 || now - newest.exited_at > max_age)
                return std::nullopt;
            return newest.create_time;
        }

        /**
         * @brief The creation time of the generation of @p pid that existed at @p time (FILETIME
         *        ticks): the newest one created no later than @p time that had not exited before
         *        it, the same rule that selects a parent. None when no such generation is known.
         *
         * Used for a socket row whose creation timestamp predates the process that holds the ID
         * now: the row belongs to an earlier holder.
         */
        [[nodiscard]] std::optional<std::uint64_t> generation_at(const std::uint32_t pid, const std::uint64_t time) const
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end() || time == 0)
                return std::nullopt;
            const auto candidate = select_parent(it->second, time);
            if (candidate.parent == nullptr)
                return std::nullopt;
            return candidate.parent->create_time;
        }

        /// Whether (pid, create_time) is in the tree.
        [[nodiscard]] bool contains(const std::uint32_t pid, const std::uint64_t create_time) const
        {
            return find_node(pid, create_time, false) != nullptr;
        }

        /// Whether (pid, create_time) is in the tree and has not exited.
        [[nodiscard]] bool is_live(const std::uint32_t pid, const std::uint64_t create_time) const
        {
            const node* n = find_node(pid, create_time, false);
            return n != nullptr && !n->exited;
        }

        /**
         * @brief The validated ancestors of a process, nearest first.
         *
         * @param create_time The process's creation time, or 0 for the newest generation of
         *        @p pid, whether it is live or exited (process_tree_tracker resolves a socket
         *        owner's live generation first and passes its creation time).
         */
        [[nodiscard]] process_ancestry ancestors_of(const std::uint32_t pid, const std::uint64_t create_time = 0) const
        {
            process_ancestry result;

            const node* current = find_node(pid, create_time, create_time == 0);
            if (current == nullptr)
            {
                result.stop = ancestry_stop::owner_unknown;
                return result;
            }

            const std::uint64_t owner_create_time = current->create_time;
            result.owner_create_time = owner_create_time;
            std::uint32_t current_pid = pid;
            for (;;)
            {
                if (!current->start_seen)
                {
                    result.stop = ancestry_stop::start_unknown;
                    result.stop_node_live = !current->exited;
                    return result;
                }
                if (current_pid == 0 || current_pid == system_pid || current->parent_pid == 0)
                {
                    result.stop = ancestry_stop::root;
                    return result;
                }
                if (current->parent_pid == current_pid)
                {
                    result.stop = ancestry_stop::cycle;
                    return result;
                }
                if (current->create_time == 0)
                {
                    result.stop = ancestry_stop::unknown_time;
                    return result;
                }
                if (result.ancestors.size() >= limits_.max_depth)
                {
                    result.stop = ancestry_stop::depth_limit;
                    return result;
                }

                const auto parent_it = by_pid_.find(current->parent_pid);
                if (parent_it == by_pid_.end() || parent_it->second.empty())
                {
                    result.stop = ancestry_stop::parent_unknown;
                    result.missing_parent_pid = current->parent_pid;
                    result.missing_parent_child_create_time = current->create_time;
                    return result;
                }

                const auto candidate = select_parent(parent_it->second, current->create_time);
                if (candidate.parent == nullptr)
                {
                    // Only generations without a creation time: the parent cannot be validated.
                    result.stop = candidate.unvalidated && !candidate.newer ? ancestry_stop::unknown_time
                                                                            : ancestry_stop::pid_reuse;
                    if (result.stop == ancestry_stop::pid_reuse)
                    {
                        result.missing_parent_pid = current->parent_pid;
                        result.missing_parent_child_create_time = current->create_time;
                    }
                    return result;
                }
                const node* parent = candidate.parent;

                const std::uint32_t parent_pid = current->parent_pid;
                const bool seen = (parent_pid == pid && parent->create_time == owner_create_time) ||
                    std::any_of(result.ancestors.begin(), result.ancestors.end(),
                        [&](const process_ancestor& a) { return a.pid == parent_pid && a.create_time == parent->create_time; });
                if (seen)
                {
                    result.stop = ancestry_stop::cycle;
                    return result;
                }

                result.ancestors.push_back(process_ancestor{ parent_pid, parent->create_time, parent->name,
                    parent->path, parent->exited, parent->exit_time, parent == &parent_it->second.back() });
                current = parent;
                current_pid = parent_pid;
            }
        }

        [[nodiscard]] statistics stats() const noexcept
        {
            return { node_count_, tombstones_.size(), kept_tombstones_, evicted_tombstones_,
                evicted_referenced_tombstones_, dropped_starts_, absent_exits_, unknown_time_removed_,
                children_.size() };
        }

        [[nodiscard]] std::size_t size() const noexcept { return node_count_; }

        void clear() noexcept
        {
            by_pid_.clear();
            children_.clear();
            tombstones_.clear();
            node_count_ = 0;
            kept_tombstones_ = 0;
            evicted_tombstones_ = 0;
            evicted_referenced_tombstones_ = 0;
            dropped_starts_ = 0;
            absent_exits_ = 0;
            unknown_time_removed_ = 0;
        }

    private:
        static constexpr std::uint32_t system_pid = 4;
        /// How many of the oldest tombstones eviction inspects for one that no node references.
        static constexpr std::size_t eviction_scan = 256;

        struct node
        {
            std::uint64_t create_time{};
            std::uint32_t parent_pid{};
            std::wstring name;
            std::wstring path;
            bool exited{};
            std::uint64_t exit_time{};
            clock::time_point exited_at{};
            clock::time_point recorded_at{};
            /// The node's entry in tombstones_ while queued (an exited node always is, except
            /// during expire()).
            std::multimap<clock::time_point, std::pair<std::uint32_t, std::uint64_t>>::iterator queue_pos{};
            bool queued{};
            /// False for a stand-in that record_exit() created before the process's start was seen.
            bool start_seen{ true };
        };

        struct parent_candidate
        {
            const node* parent{ nullptr };
            bool unvalidated{ false };  ///< a generation without a creation time was skipped
            bool newer{ false };        ///< a generation created after the child (or exited before it) was seen
        };

        /// The generation of a parent PID that is the parent of a child created at @p child_create_time:
        /// the newest one created no later than the child that had not exited before it.
        static parent_candidate select_parent(const std::vector<node>& generations, const std::uint64_t child_create_time)
        {
            parent_candidate candidate;
            for (auto it = generations.rbegin(); it != generations.rend(); ++it)
            {
                if (it->create_time == 0)
                {
                    candidate.unvalidated = true;
                    continue;
                }
                if (it->create_time <= child_create_time)
                {
                    if (!(it->exited && it->exit_time != 0 && it->exit_time < child_create_time))
                        candidate.parent = &*it;
                    else
                        candidate.newer = true; // exited before the child was created: not its parent
                    break;
                }
                candidate.newer = true;
            }
            return candidate;
        }

        static node* find_generation(std::vector<node>& generations, const std::uint64_t create_time)
        {
            for (auto& n : generations)
            {
                if (n.create_time == create_time)
                    return &n;
            }
            return nullptr;
        }

        /// @param newest_if_zero With create_time 0: the newest generation instead of one whose
        ///        creation time is unknown.
        [[nodiscard]] const node* find_node(const std::uint32_t pid, const std::uint64_t create_time,
            const bool newest_if_zero = true) const
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end() || it->second.empty())
                return nullptr;
            if (create_time == 0 && newest_if_zero)
                return &it->second.back();
            for (const auto& n : it->second)
            {
                if (n.create_time == create_time)
                    return &n;
            }
            return nullptr;
        }

        node* find_exit_target(const std::uint32_t pid, const std::uint64_t create_time)
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end())
                return nullptr;
            if (create_time != 0)
                return find_generation(it->second, create_time);
            for (auto generation = it->second.rbegin(); generation != it->second.rend(); ++generation)
            {
                if (!generation->exited)
                    return &*generation;
            }
            return nullptr;
        }

        void mark_exited(const std::uint32_t pid, node& n, const std::uint64_t exit_time, const clock::time_point now)
        {
            n.exited = true;
            n.exit_time = exit_time;
            n.exited_at = now;
            n.queue_pos = tombstones_.emplace(now, std::make_pair(pid, n.create_time));
            n.queued = true;
        }

        [[nodiscard]] node* find_mutable(const std::uint32_t pid, const std::uint64_t create_time)
        {
            const auto it = by_pid_.find(pid);
            return it == by_pid_.end() ? nullptr : find_generation(it->second, create_time);
        }

        /**
         * @brief Erases an expired tombstone nobody references, then releases the tombstone of
         *        its parent in the same pass when that one only waited for it.
         *
         * A parent is released when it has exited, its own retention time has passed (so it is
         * not cut short), and nothing else references it. This continues up the chain, so a
         * chain whose last descendant has exited is freed in one pass instead of one level per
         * TTL. A parent that exited recently keeps its full retention.
         */
        void release_tombstone(std::uint32_t pid, std::uint64_t create_time, const clock::time_point now)
        {
            for (;;)
            {
                node* n = find_mutable(pid, create_time);
                if (n == nullptr || !n->exited)
                    return;

                std::optional<std::pair<std::uint32_t, std::uint64_t>> parent_key;
                if (n->parent_pid != 0)
                {
                    if (const auto generations = by_pid_.find(n->parent_pid); generations != by_pid_.end())
                    {
                        const auto candidate = select_parent(generations->second, create_time);
                        if (candidate.parent != nullptr && candidate.parent->exited &&
                            candidate.parent->exited_at + limits_.tombstone_ttl <= now)
                            parent_key = std::make_pair(n->parent_pid, candidate.parent->create_time);
                    }
                }

                if (n->queued)
                {
                    tombstones_.erase(n->queue_pos);
                    n->queued = false;
                }
                erase_node(pid, create_time);

                if (!parent_key || is_referenced(parent_key->first, parent_key->second))
                    return;
                std::tie(pid, create_time) = *parent_key;
            }
        }

        /// Whether a node of the tree other than the tombstone itself has (pid, create_time) as its
        /// validated parent.
        [[nodiscard]] bool is_referenced(const std::uint32_t pid, const std::uint64_t create_time) const
        {
            if (create_time == 0)
                return false; // never accepted as a parent
            const auto generations = by_pid_.find(pid);
            if (generations == by_pid_.end())
                return false;
            const auto [first, last] = children_.equal_range(pid);
            for (auto it = first; it != last; ++it)
            {
                const auto [child_pid, child_create_time] = it->second;
                if (child_create_time == 0 || (child_pid == pid && child_create_time == create_time))
                    continue;
                const node* child = find_node(child_pid, child_create_time, false);
                if (child == nullptr || child->parent_pid != pid)
                    continue;
                const auto candidate = select_parent(generations->second, child_create_time);
                if (candidate.parent != nullptr && candidate.parent->create_time == create_time)
                    return true;
            }
            return false;
        }

        using node_key = std::pair<std::uint32_t, std::uint64_t>;

        /// The (PID, creation time) of the tombstone a process being recorded will take as its
        /// parent, if it has one: such a tombstone must survive the eviction that makes room
        /// for the process.
        [[nodiscard]] std::optional<node_key> parent_key_of(const process_start_record& record) const
        {
            if (record.parent_pid == 0 || record.create_time == 0 || record.parent_pid == record.pid)
                return std::nullopt;
            const auto it = by_pid_.find(record.parent_pid);
            if (it == by_pid_.end())
                return std::nullopt;
            const auto candidate = select_parent(it->second, record.create_time);
            if (candidate.parent == nullptr || !candidate.parent->exited)
                return std::nullopt;
            return node_key{ record.parent_pid, candidate.parent->create_time };
        }

        /// Evicts the oldest tombstone that no node references, or the oldest one at all, never
        /// @p keep. False when there is nothing to evict.
        bool evict_one_tombstone(const std::optional<node_key>& keep = std::nullopt)
        {
            auto victim = tombstones_.end();
            auto oldest = tombstones_.end();
            std::size_t inspected = 0;
            for (auto it = tombstones_.begin(); it != tombstones_.end() && inspected < eviction_scan; ++it, ++inspected)
            {
                if (keep && it->second == *keep)
                    continue;
                if (!is_referenced(it->second.first, it->second.second))
                {
                    victim = it;
                    break;
                }
                if (oldest == tombstones_.end())
                    oldest = it;
            }
            if (victim == tombstones_.end())
            {
                if (oldest == tombstones_.end())
                    return false; // no tombstone, or only the protected one
                ++evicted_referenced_tombstones_;
                victim = oldest;
            }
            const auto [pid, create_time] = victim->second;
            tombstones_.erase(victim);
            erase_node(pid, create_time);
            ++evicted_tombstones_;
            return true;
        }

        void add_child_link(const std::uint32_t parent_pid, const std::uint32_t pid, const std::uint64_t create_time)
        {
            children_.emplace(parent_pid, std::make_pair(pid, create_time));
        }

        void remove_child_link(const std::uint32_t parent_pid, const std::uint32_t pid, const std::uint64_t create_time)
        {
            const auto [first, last] = children_.equal_range(parent_pid);
            for (auto it = first; it != last; ++it)
            {
                if (it->second.first == pid && it->second.second == create_time)
                {
                    children_.erase(it);
                    return;
                }
            }
        }

        void erase_node(const std::uint32_t pid, const std::uint64_t create_time)
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end())
                return;
            auto& generations = it->second;
            const auto position = std::find_if(generations.begin(), generations.end(),
                [create_time](const node& n) { return n.create_time == create_time && n.exited; });
            if (position != generations.end())
            {
                if (position->parent_pid != 0)
                    remove_child_link(position->parent_pid, pid, create_time);
                generations.erase(position);
                --node_count_;
            }
            if (generations.empty())
                by_pid_.erase(it);
        }

        /// Removes the generations of @p pid whose creation time is unknown, with their tombstone
        /// entries and parent links.
        void remove_unknown_time_generations(const std::uint32_t pid)
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end())
                return;
            auto& generations = it->second;
            for (auto position = generations.begin(); position != generations.end();)
            {
                if (position->create_time != 0)
                {
                    ++position;
                    continue;
                }
                if (position->parent_pid != 0)
                    remove_child_link(position->parent_pid, pid, 0);
                if (position->exited)
                {
                    for (auto entry = tombstones_.begin(); entry != tombstones_.end(); ++entry)
                    {
                        if (entry->second.first == pid && entry->second.second == 0)
                        {
                            tombstones_.erase(entry);
                            break;
                        }
                    }
                }
                position = generations.erase(position);
                --node_count_;
                ++unknown_time_removed_;
            }
            // The caller inserts a generation right after, so an empty vector is kept.
        }

        limits limits_{};
        std::unordered_map<std::uint32_t, std::vector<node>> by_pid_;
        /// parent PID -> (PID, creation time) of each node recorded with that parent PID.
        std::unordered_multimap<std::uint32_t, std::pair<std::uint32_t, std::uint64_t>> children_;
        std::multimap<clock::time_point, std::pair<std::uint32_t, std::uint64_t>> tombstones_;
        std::size_t node_count_{};
        std::size_t kept_tombstones_{};
        std::uint64_t evicted_tombstones_{};
        std::uint64_t evicted_referenced_tombstones_{};
        std::uint64_t dropped_starts_{};
        std::uint64_t absent_exits_{};
        std::uint64_t unknown_time_removed_{};
    };

    /// Win32 errors the owner resolution distinguishes (kept here so the rule is portable and tested).
    inline constexpr std::uint32_t owner_error_access_denied = 5;      ///< ERROR_ACCESS_DENIED
    inline constexpr std::uint32_t owner_error_invalid_parameter = 87; ///< ERROR_INVALID_PARAMETER

    /// What to do with the creation time the tree holds for a socket owner's PID.
    enum class owner_resolution : std::uint8_t
    {
        use_tree,   ///< the tree's newest generation is the owner
        query_new,  ///< another process holds the ID (or the tree has none): query and record it
        unknown     ///< the owner cannot be established: its traffic is not attributed
    };

    /**
     * @brief Decides which generation owns a PID, from the tree's newest generation and the result
     *        of asking Windows for the creation time of the process that holds the ID now.
     *
     * @param state The state of the tree's newest generation of the PID.
     * @param recent_exit The newest generation exited recently (process_tree::recently_exited_create_time).
     * @param error ERROR_SUCCESS, or the OpenProcess/GetProcessTimes error of the query.
     * @param same_time On success: the held process was created at the tree's creation time.
     *
     *  - The query succeeded: the same creation time confirms the tree (also for an exited
     *    generation whose process object is still open somewhere); another one is a new holder.
     *  - ERROR_INVALID_PARAMETER: no process holds the ID. A live generation whose exit has not
     *    been reported yet, and a generation that exited recently, are the owner of the row;
     *    an old exit says nothing about it.
     *  - ERROR_ACCESS_DENIED: some process holds the ID but cannot be opened (a protected one).
     *    A live generation stays the answer, as before, so such processes keep working; an
     *    exited one was replaced by a process that cannot be identified.
     *  - Any other failure is not a confirmation: with a live generation the ID may have been
     *    reused after a lost exit event, so the owner is unknown rather than the old process.
     */
    [[nodiscard]] inline owner_resolution resolve_owner_generation(const process_tree::pid_state state,
        const bool recent_exit, const std::uint32_t error, const bool same_time) noexcept
    {
        if (state == process_tree::pid_state::unknown)
            return owner_resolution::query_new;

        const bool live = state == process_tree::pid_state::live;
        if (error == 0)
            return same_time ? owner_resolution::use_tree : owner_resolution::query_new;
        if (error == owner_error_invalid_parameter)
            return (live || recent_exit) ? owner_resolution::use_tree : owner_resolution::query_new;
        if (error == owner_error_access_denied)
            return live ? owner_resolution::use_tree : owner_resolution::query_new;
        return live ? owner_resolution::unknown : owner_resolution::query_new;
    }

    /**
     * @brief Whether an ancestor taken from the tree must be confirmed with Windows before a
     *        descendant inherits from it.
     *
     * The tree accepts as a parent a generation whose exit it has not seen (a ProcessStop still
     * in flight, or lost) and one marked exited without an exit time. In both cases the ID may
     * have been given to another process before the child was created, and that process,
     * whose ProcessStart may also still be in flight, is then the real parent. Only the newest
     * generation of an ID can be stale this way: a newer one bounds the older one's life.
     */
    [[nodiscard]] inline bool ancestor_needs_confirmation(const process_ancestor& ancestor) noexcept
    {
        return ancestor.newest && ancestor.create_time != 0 && (!ancestor.exited || ancestor.exit_time == 0);
    }

    /// The outcome of asking Windows who holds an ancestor's process ID (see confirm_ancestor()).
    enum class ancestor_confirmation : std::uint8_t
    {
        keep,     ///< the tree's ancestor stands (confirmed, or nothing better is known)
        replaced  ///< another process held the ID when the child was created: record it and walk again
    };

    /**
     * @brief Decides whether an ancestor stands, from the creation time of the process that holds
     *        its ID now.
     *
     * @param ancestor_create_time The ancestor's creation time in the tree.
     * @param child_create_time    The creation time of the ancestor's child in the walk.
     * @param error                ERROR_SUCCESS, or the OpenProcess/GetProcessTimes error.
     * @param holder_create_time   On success: the creation time of the process holding the ID.
     *
     * A holder created after the ancestor and no later than the child means the ancestor had
     * exited before the child was created, so the holder is the child's parent. A holder created
     * after the child says nothing against the ancestor (the ID was reused later), and a failed
     * query (no holder, or a protected one) gives nothing better than the tree.
     */
    [[nodiscard]] inline ancestor_confirmation confirm_ancestor(const std::uint64_t ancestor_create_time,
        const std::uint64_t child_create_time, const std::uint32_t error, const std::uint64_t holder_create_time) noexcept
    {
        if (error != 0 || holder_create_time == 0)
            return ancestor_confirmation::keep;
        if (holder_create_time > ancestor_create_time && holder_create_time <= child_create_time)
            return ancestor_confirmation::replaced;
        return ancestor_confirmation::keep;
    }

    /// FILETIME ticks of 2000-01-01 00:00 UTC; a socket timestamp before it is not a FILETIME.
    inline constexpr std::uint64_t filetime_year_2000 = 125911584000000000ull;
    /// FILETIME ticks per second.
    inline constexpr std::uint64_t filetime_ticks_per_second = 10'000'000ull;

    /**
     * @brief Whether a socket row's creation timestamp shows that the process created at
     *        @p holder_create_time cannot own it.
     *
     * The owner-module tables report when the connection or endpoint was created
     * (liCreateTimestamp, FILETIME). A process created after that holds the row's PID only
     * because the owner exited and Windows gave the ID to it. A timestamp that is 0, before
     * 2000, or later than @p now_filetime plus a minute is not trusted, so the check never
     * rejects an owner on a value it cannot interpret.
     */
    [[nodiscard]] inline bool holder_postdates_row(const std::uint64_t holder_create_time, const std::int64_t row_created,
        const std::uint64_t now_filetime) noexcept
    {
        if (row_created <= 0 || holder_create_time == 0)
            return false;
        const auto row = static_cast<std::uint64_t>(row_created);
        if (row < filetime_year_2000 || row > now_filetime + 60 * filetime_ticks_per_second)
            return false;
        return holder_create_time > row;
    }

    /**
     * @brief Whether a process snapshot entry can be recorded: its parent and name come from the
     *        snapshot, its creation time from opening the ID afterwards. A process created after
     *        @p snapshot_time (FILETIME ticks, read just before the snapshot) is another holder of
     *        the ID, so the two halves would describe different processes; its own ProcessStart
     *        records it. A creation time of 0 (could not be opened) or an unknown snapshot time
     *        keeps the entry.
     */
    [[nodiscard]] inline bool snapshot_entry_is_consistent(const std::uint64_t create_time,
        const std::uint64_t snapshot_time) noexcept
    {
        return create_time == 0 || snapshot_time == 0 || create_time <= snapshot_time;
    }

    /**
     * @brief Whether a failed synchronous query of a process ID is remembered for a short time.
     *
     * ERROR_INVALID_PARAMETER means no process holds the ID: a new process can get it and
     * connect at once, so it is not remembered. Access denied, and a process that opened but
     * gave no usable path or creation time (@p error 0), fail again for the same process.
     */
    [[nodiscard]] inline bool negative_cache_query_failure(const std::uint32_t error) noexcept
    {
        return error != owner_error_invalid_parameter;
    }

    /// Where a growing path buffer starts and stops (the limits owner_module_resolver uses).
    inline constexpr std::size_t image_path_initial_size = 1024;
    inline constexpr std::size_t image_path_max_size = 32768;
    inline constexpr std::uint32_t owner_error_insufficient_buffer = 122; ///< ERROR_INSUFFICIENT_BUFFER

    /**
     * @brief Reads a string into a buffer that doubles while the call reports ERROR_INSUFFICIENT_BUFFER.
     *
     * @param read Called with the buffer and its capacity in characters; on success it stores the
     *        length written in the second argument and returns 0, otherwise it returns the error.
     * @return The string, or an empty one when the call failed or the buffer limit was reached.
     */
    template <typename Read>
    [[nodiscard]] std::wstring read_growing_string(Read&& read)
    {
        for (std::size_t capacity = image_path_initial_size; capacity <= image_path_max_size; capacity *= 2)
        {
            std::wstring buffer(capacity, L'\0');
            std::uint32_t length = static_cast<std::uint32_t>(capacity);
            const std::uint32_t error = read(buffer.data(), length);
            if (error == 0)
            {
                buffer.resize(length);
                return buffer;
            }
            if (error != owner_error_insufficient_buffer)
                break;
        }
        return {};
    }
}
