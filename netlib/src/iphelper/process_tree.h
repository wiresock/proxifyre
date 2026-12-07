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
//     reported as reused and the walk stops (the owner gets no inherited rule: fail-direct).
//   - A creation time of 0 means unknown; a node with an unknown creation time is never accepted
//     as a parent, and a walk from one stops at once.
//
// Tombstones: an exited process stays in the tree for limits::tombstone_ttl so that its late
// children (and their children) still resolve their ancestry. The tree is bounded by
// limits::max_nodes; when it is full the oldest tombstone is evicted first, and a new process is
// dropped only when every node is a live process.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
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
    };

    /// One ancestor of a process, nearest first in process_ancestry::ancestors.
    struct process_ancestor
    {
        std::uint32_t pid{};
        std::uint64_t create_time{};
        std::wstring name;
        std::wstring path;
        bool exited{};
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
        cycle            ///< a node was reached twice
    };

    /// The result of process_tree::ancestors_of().
    struct process_ancestry
    {
        std::vector<process_ancestor> ancestors;  ///< nearest first; the process itself is not included
        ancestry_stop stop{ ancestry_stop::owner_unknown };
        /// For parent_unknown: the missing parent's PID and the creation time of its child (the
        /// last node reached), so a caller can look the parent up and validate it.
        std::uint32_t missing_parent_pid{};
        std::uint64_t missing_parent_child_create_time{};
    };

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
     *   - "\DEVICE\MUP\SERVER\X" becomes "\\SERVER\X";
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

        if (nt_path.starts_with(mup) && nt_path.size() > mup.size())
            return L"\\\\" + std::wstring(nt_path.substr(mup.size()));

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
            /// How long an exited process is kept for the ancestry of its late descendants.
            clock::duration tombstone_ttl{ std::chrono::minutes(10) };
            /// Upper bound of live processes and tombstones together.
            std::size_t max_nodes{ 65536 };
            /// Upper bound of the ancestors one walk collects.
            std::size_t max_depth{ 32 };
        };

        struct statistics
        {
            std::size_t nodes{};
            std::size_t tombstones{};
            std::uint64_t evicted_tombstones{};  ///< tombstones removed early because the tree was full
            std::uint64_t dropped_starts{};      ///< starts not recorded because the tree was full of live processes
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
         * tombstones.
         */
        void record_start(const process_start_record& record, const clock::time_point now)
        {
            if (const auto it = by_pid_.find(record.pid); it != by_pid_.end())
            {
                if (auto* existing = find_generation(it->second, record.create_time))
                {
                    if (existing->parent_pid == 0)
                        existing->parent_pid = record.parent_pid;
                    if (existing->name.empty())
                        existing->name = record.name;
                    if (existing->path.empty())
                        existing->path = record.path;
                    return;
                }

                if (record.create_time != 0)
                {
                    for (auto& older : it->second)
                    {
                        if (!older.exited && older.create_time != 0 && older.create_time < record.create_time)
                            mark_exited(record.pid, older, 0, now);
                    }
                }
            }

            // Eviction may erase any PID's entry, so the generations are looked up afterwards.
            if (node_count_ >= limits_.max_nodes && !evict_oldest_tombstone())
            {
                ++dropped_starts_;
                return;
            }

            node added;
            added.create_time = record.create_time;
            added.parent_pid = record.parent_pid;
            added.name = record.name;
            added.path = record.path;
            auto& generations = by_pid_[record.pid];
            const auto position = std::upper_bound(generations.begin(), generations.end(), record.create_time,
                [](const std::uint64_t time, const node& n) { return time < n.create_time; });
            generations.insert(position, std::move(added));
            ++node_count_;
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
            }

            if (target->exited)
            {
                if (target->exit_time == 0)
                    target->exit_time = exit_time;
                return;
            }
            mark_exited(pid, *target, exit_time, now);
        }

        /// Removes the tombstones older than limits::tombstone_ttl.
        void expire(const clock::time_point now)
        {
            while (!tombstones_.empty() && tombstones_.begin()->first + limits_.tombstone_ttl <= now)
            {
                const auto [pid, create_time] = tombstones_.begin()->second;
                tombstones_.erase(tombstones_.begin());
                erase_node(pid, create_time);
            }
        }

        /// The creation time of the newest generation (live or exited) of @p pid, if any.
        [[nodiscard]] std::optional<std::uint64_t> newest_create_time(const std::uint32_t pid) const
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end() || it->second.empty())
                return std::nullopt;
            return it->second.back().create_time;
        }

        /// Whether (pid, create_time) is in the tree.
        [[nodiscard]] bool contains(const std::uint32_t pid, const std::uint64_t create_time) const
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end())
                return false;
            return std::any_of(it->second.begin(), it->second.end(),
                [create_time](const node& n) { return n.create_time == create_time; });
        }

        /**
         * @brief The validated ancestors of a process, nearest first.
         *
         * @param create_time The process's creation time, or 0 for the newest generation of
         *        @p pid (the router knows a socket owner by its PID only; the owner of a captured
         *        connection is that PID's current or most recent process).
         */
        [[nodiscard]] process_ancestry ancestors_of(const std::uint32_t pid, const std::uint64_t create_time = 0) const
        {
            process_ancestry result;

            const node* current = find_node(pid, create_time);
            if (current == nullptr)
            {
                result.stop = ancestry_stop::owner_unknown;
                return result;
            }

            const std::uint64_t owner_create_time = current->create_time;
            std::uint32_t current_pid = pid;
            for (;;)
            {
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

                const node* parent = nullptr;
                bool unvalidated = false;
                bool newer = false;
                const auto& generations = parent_it->second;
                for (auto it = generations.rbegin(); it != generations.rend(); ++it)
                {
                    if (it->create_time == 0)
                    {
                        unvalidated = true;
                        continue;
                    }
                    if (it->create_time <= current->create_time)
                    {
                        if (!(it->exited && it->exit_time != 0 && it->exit_time < current->create_time))
                            parent = &*it;
                        else
                            newer = true; // exited before the child was created: not its parent
                        break;
                    }
                    newer = true;
                }
                if (parent == nullptr)
                {
                    // Only generations without a creation time: the parent cannot be validated.
                    result.stop = unvalidated && !newer ? ancestry_stop::unknown_time : ancestry_stop::pid_reuse;
                    return result;
                }

                const std::uint32_t parent_pid = current->parent_pid;
                const bool seen = (parent_pid == pid && parent->create_time == owner_create_time) ||
                    std::any_of(result.ancestors.begin(), result.ancestors.end(),
                        [&](const process_ancestor& a) { return a.pid == parent_pid && a.create_time == parent->create_time; });
                if (seen)
                {
                    result.stop = ancestry_stop::cycle;
                    return result;
                }

                result.ancestors.push_back(
                    process_ancestor{ parent_pid, parent->create_time, parent->name, parent->path, parent->exited });
                current = parent;
                current_pid = parent_pid;
            }
        }

        [[nodiscard]] statistics stats() const noexcept
        {
            return { node_count_, tombstones_.size(), evicted_tombstones_, dropped_starts_ };
        }

        [[nodiscard]] std::size_t size() const noexcept { return node_count_; }

        void clear() noexcept
        {
            by_pid_.clear();
            tombstones_.clear();
            node_count_ = 0;
        }

    private:
        static constexpr std::uint32_t system_pid = 4;

        struct node
        {
            std::uint64_t create_time{};
            std::uint32_t parent_pid{};
            std::wstring name;
            std::wstring path;
            bool exited{};
            std::uint64_t exit_time{};
            clock::time_point exited_at{};
        };

        static node* find_generation(std::vector<node>& generations, const std::uint64_t create_time)
        {
            for (auto& n : generations)
            {
                if (n.create_time == create_time)
                    return &n;
            }
            return nullptr;
        }

        [[nodiscard]] const node* find_node(const std::uint32_t pid, const std::uint64_t create_time) const
        {
            const auto it = by_pid_.find(pid);
            if (it == by_pid_.end() || it->second.empty())
                return nullptr;
            if (create_time == 0)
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
            tombstones_.emplace(now, std::make_pair(pid, n.create_time));
        }

        bool evict_oldest_tombstone()
        {
            if (tombstones_.empty())
                return false;
            const auto [pid, create_time] = tombstones_.begin()->second;
            tombstones_.erase(tombstones_.begin());
            erase_node(pid, create_time);
            ++evicted_tombstones_;
            return true;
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
                generations.erase(position);
                --node_count_;
            }
            if (generations.empty())
                by_pid_.erase(it);
        }

        limits limits_{};
        std::unordered_map<std::uint32_t, std::vector<node>> by_pid_;
        std::multimap<clock::time_point, std::pair<std::uint32_t, std::uint64_t>> tombstones_;
        std::size_t node_count_{};
        std::uint64_t evicted_tombstones_{};
        std::uint64_t dropped_starts_{};
    };
}
