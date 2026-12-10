#pragma once

// Process-tree tracking for child-process inheritance ("includeChildren" rules).
//
// process_tree_tracker keeps a process_tree (process_tree.h) up to date while at least one
// enabled rule uses includeChildren. socks_local_router starts it in start() only in that case,
// and stops it in stop(), so a configuration without includeChildren runs no session, no thread,
// and no snapshot, exactly as before.
//
// Sources:
//   1. A real-time ETW session (fixed name process_tree_tracker::session_name) on
//      Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}, keyword
//      WINEVENT_KEYWORD_PROCESS (0x10), events 1 (ProcessStart) and 2 (ProcessStop). Events are
//      decoded with TDH by property name, so no field offset is assumed. ProcessStart's NT image
//      path is converted to the Win32 form with the drive-letter device map; a path the map
//      cannot convert (a volume mounted moments ago) is asked from the new process itself.
//   2. A seed taken after the session is running: a Toolhelp32 process snapshot (process and
//      parent IDs) with each process's creation time (GetProcessTimes) and full image path
//      (QueryFullProcessImageNameW). An entry whose ID is held by a process created after the
//      snapshot (the listed one exited and the ID was reused before it was opened) is skipped.
//   3. A synchronous query when the router asks for a process that is not in the tree yet (its
//      first connection can arrive before its ProcessStart event is delivered): creation time,
//      image path, and parent ID (NtQueryInformationProcess, ProcessBasicInformation) of the live
//      process, for the process itself and for missing ancestors that are still alive.
//
//   4. A periodic reconcile (every reconcile_interval, and soon after ETW reports lost events):
//      the same snapshot again, so that processes whose ProcessStart was lost are added and
//      processes whose ProcessStop was lost are marked exited (process_tree::mark_absent_exited).
//
// Socket owners: owner_ancestry() resolves the owner's own generation first. A PID whose newest
// generation in the tree is live is that process, confirmed with one GetProcessTimes call
// (also when its ancestry is already memoized) so a ProcessStop in flight or lost cannot let
// a new holder of the ID walk as the old one; when it is exited or unknown (the ID may have
// been reused, or the start was not seen yet) the live process is queried, so a new holder of
// a PID is never walked as the dead previous holder. If no process holds the ID, a generation
// that exited within exited_owner_grace is the owner of its socket row (a short-lived helper
// that connects and exits); a confirmation that fails for any other reason than a protected
// process leaves the owner unknown (resolve_owner_generation()). After the session was lost the owner is
// always identified with GetProcessTimes (one syscall per new connection, not per packet). A
// process created after the socket row (liCreateTimestamp) is not its owner: the ID was reused,
// and the tree's generation at the row's creation, if any, is taken instead.
// Ancestors: an ancestor the tree still holds as live, or as exited without an exit time, is
// confirmed with one GetProcessTimes call when the ancestry is walked; if another process held
// its ID when the child was created, that process is recorded and the walk repeated, so a
// ProcessStop in flight or lost cannot attach a child to the previous holder of its parent's ID.
// The ancestry is then memoized per
// (PID, creation time): every later connection of the same process gets the same answer
// without walking the tree, and the answer does not change while the process lives. The memo is
// bounded (memo_limit) and pruned of exited processes by housekeeping.
//
// Single instance: the session name is fixed, and a start stops a session of that name left
// behind by a crashed engine. A second engine on the same system would stop the first one's
// live session, so starting also takes a mutex inside a private namespace
// (instance_namespace_alias) whose boundary descriptor contains the Administrators SID: only a
// process whose token has Administrators enabled can create or open the namespace, so an
// unprivileged process cannot create the name first and disable inheritance (a mutex in
// Global\ could be pre-created by any user, whatever DACL the engine would set on its own
// object). When the mutex already exists another engine is tracking, and this one runs
// without inheritance (warning) and does not touch the session. The kernel closes a crashed
// engine's handles, so a stale session is still found and stopped. (Per-instance session
// names were not used: stale sessions would then need enumeration and an owner-liveness
// check, and each leak would hold one of the system's limited ETW sessions until reboot.)
//
// Failure handling: if the session cannot be started (no administrator rights, the system-wide
// session limit, a Windows version that does not keep EVENT_TRACE_INDEPENDENT_SESSION_MODE,
// another engine already tracking), the tracker is not running and the router routes every
// owner exactly as without includeChildren. If the session stops unexpectedly later, the tree
// stops learning; the router keeps using what was learned (memoized ancestries, exact
// (PID, creation time) lookups, no further synchronous recording), so decisions already made
// do not change. Each reason is logged as a warning; the router then logs an error that
// includeChildren is off for the run.

#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <tlhelp32.h>
#include <sddl.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <iterator>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "process_tree.h"
#include "owner_row_carry.h"
#include "../tools/invariant_case.h"
#include "../tools/strings.h"

#pragma comment(lib, "tdh.lib")
#pragma comment(lib, "advapi32.lib")

namespace iphelper
{
    namespace process_tree_detail
    {
        /// Closes a kernel handle when it goes out of scope, on every path out (an allocation
        /// failure included). Both nullptr and INVALID_HANDLE_VALUE mean "no handle".
        class scoped_handle final
        {
        public:
            explicit scoped_handle(const HANDLE handle = nullptr) noexcept
                : handle_(handle == INVALID_HANDLE_VALUE ? nullptr : handle) {}
            scoped_handle(const scoped_handle&) = delete;
            scoped_handle& operator=(const scoped_handle&) = delete;
            ~scoped_handle()
            {
                if (handle_ != nullptr)
                    CloseHandle(handle_);
            }

            [[nodiscard]] HANDLE get() const noexcept { return handle_; }
            [[nodiscard]] explicit operator bool() const noexcept { return handle_ != nullptr; }

        private:
            HANDLE handle_;
        };
    }

    class process_tree_tracker final : public netlib::log::logger<process_tree_tracker>
    {
        using log_level = netlib::log::log_level;

    public:
        /// Fixed session name: a session left behind by a crashed engine is stopped at start.
        static constexpr const wchar_t* session_name = L"ProxiFyreProcessTree";
        /// The private namespace and the mutex inside it that are held while tracking, so a
        /// second engine does not stop this one's session. The boundary descriptor's name is
        /// not a kernel object name; it only has to be the same in every engine.
        static constexpr const wchar_t* instance_namespace_alias = L"ProxiFyreProcessTreeNs";
        static constexpr const wchar_t* instance_boundary_name = L"ProxiFyreProcessTreeBoundary";
        static constexpr const wchar_t* instance_mutex_name = L"ProxiFyreProcessTreeNs\\Instance";

        struct counters
        {
            std::uint64_t starts{};
            std::uint64_t stops{};
            std::uint64_t parse_failures{};
            std::uint64_t sync_queries{};
            std::uint64_t sync_failures{};
            std::uint64_t reconciles{};
            std::uint64_t memoized{};
            unsigned long events_lost{};
            unsigned long realtime_buffers_lost{};
        };

        explicit process_tree_tracker(const log_level level = log_level::error,
            std::shared_ptr<std::ostream> stream = nullptr)
            : logger(level, std::move(stream))
        {
        }

        ~process_tree_tracker()
        {
            try
            {
                stop();
            }
            catch (...)
            {
                // A destructor must not throw; stop() logs its own failures.
            }
        }

        process_tree_tracker(const process_tree_tracker&) = delete;
        process_tree_tracker& operator=(const process_tree_tracker&) = delete;
        process_tree_tracker(process_tree_tracker&&) = delete;
        process_tree_tracker& operator=(process_tree_tracker&&) = delete;

        /// Whether the session delivers events. It turns false when the session stops
        /// unexpectedly; owner_ancestry() then answers from what was learned.
        [[nodiscard]] bool running() const noexcept { return running_.load(std::memory_order_acquire); }

        /**
         * @brief Starts the ETW session, the consumer, the seed, and housekeeping.
         *
         * Not thread-safe with stop(); the router calls both under its lifecycle mutex.
         * @return true when tracking runs. On false a warning naming the cause was logged.
         */
        bool start()
        {
            if (started_ && running())
                return true;
            stop();

            stopping_.store(false);
            reset_counters();
            {
                std::unique_lock lock(tree_mutex_);
                tree_.clear();
            }
            {
                std::scoped_lock lock(negative_mutex_);
                failed_queries_.clear();
            }
            {
                std::unique_lock lock(memo_mutex_);
                memo_.clear();
            }
            logged_stats_ = {};

            if (!acquire_instance_guard())
                return false;

            // A session left behind by an engine that did not stop cleanly would make StartTrace
            // fail with ERROR_ALREADY_EXISTS; the name is fixed so it can be found and stopped.
            {
                auto props = make_properties();
                const auto status = ControlTraceW(0, session_name, props.get(), EVENT_TRACE_CONTROL_STOP);
                if (status == ERROR_SUCCESS || status == ERROR_MORE_DATA)
                    NETLIB_LOG(log_level::info, "Process tree: stopped a stale ETW session {} left by an earlier run",
                        tools::strings::to_string(session_name));
            }

            if (!start_session())
            {
                release_instance_guard();
                return false;
            }

            if (!enable_provider())
            {
                stop_session();
                release_instance_guard();
                return false;
            }

            refresh_device_map();

            // Running from before the consumer starts: if ProcessTrace returns at once, the
            // consumer thread's "stopped unexpectedly" store cannot be overwritten by this one.
            running_.store(true, std::memory_order_release);
            if (!start_consumer())
            {
                running_.store(false, std::memory_order_release);
                stop_session();
                release_instance_guard();
                return false;
            }

            seed();

            if (!running())
            {
                // The session ended during the start (the consumer logged why).
                stopping_.store(true);
                cleanup_session();
                release_instance_guard();
                return false;
            }

            started_ = true;
            housekeeping_thread_ = std::thread(&process_tree_tracker::housekeeping_proc, this);

            std::size_t nodes;
            {
                std::shared_lock lock(tree_mutex_);
                nodes = tree_.size();
            }
            NETLIB_LOG(log_level::info,
                "Process tree tracking for includeChildren rules is running (ETW session {}, Kernel-Process "
                "ProcessStart/ProcessStop{}); {} processes seeded from a snapshot",
                tools::strings::to_string(session_name), event_id_filter_ ? "" : ", without the event-ID filter",
                nodes);
            return true;
        }

        /// Stops tracking and logs the session's counters. Safe to call repeatedly.
        void stop()
        {
            const bool was_started = std::exchange(started_, false);
            const bool was_running = running_.exchange(false, std::memory_order_acq_rel);
            stopping_.store(true);
            {
                std::scoped_lock lock(housekeeping_mutex_);
                housekeeping_stop_ = true;
            }
            housekeeping_cv_.notify_all();
            if (housekeeping_thread_.joinable())
                housekeeping_thread_.join();
            {
                std::scoped_lock lock(housekeeping_mutex_);
                housekeeping_stop_ = false;
            }

            if (was_running)
                query_session_counters();
            const auto c = get_counters();

            cleanup_session();
            release_instance_guard();

            if (was_started)
            {
                process_tree::statistics t;
                {
                    std::shared_lock lock(tree_mutex_);
                    t = tree_.stats();
                }
                NETLIB_LOG(log_level::info,
                    "Process tree tracking stopped: {} process starts, {} stops, {} undecodable events, {} synchronous "
                    "queries ({} failed), {} reconciles, {} ancestries memoized, {} ETW events lost, {} real-time "
                    "buffers lost; tree: {}; {} routing decisions carried across table refreshes",
                    c.starts, c.stops, c.parse_failures, c.sync_queries, c.sync_failures, c.reconciles, c.memoized,
                    c.events_lost, c.realtime_buffers_lost, stats_text(t),
                    row_decisions_carried.load(std::memory_order_relaxed));
            }
        }

        /**
         * @brief The validated ancestors of the socket owner with process ID @p pid.
         *
         * The owner's generation is resolved first (see the file comment), then the ancestry of
         * that (PID, creation time) is taken from the memo or walked. While the session runs,
         * missing nodes (the owner, or an ancestor that is still alive) are queried synchronously
         * and recorded before the walk is repeated, at most max_sync_queries times. So is a
         * parent ID whose only generations in the tree cannot be the parent (pid_reuse): the real
         * parent can be a newer holder of the ID whose ProcessStart is still in flight.
         *
         * Each ancestor whose exit the tree has not seen with a time, and that is the newest
         * generation of its ID, is confirmed with one GetProcessTimes call (at most
         * max_ancestor_confirmations per walk): if another process held the ID when the child was
         * created, the ancestor's exit was in flight or lost, so that process is recorded and the
         * walk repeated (confirm_ancestor()).
         *
         * An answer that ends at an unknown or reused parent is memoized only once the owner is
         * older than memo_settle_time, so a parent whose ProcessStart event was still in flight
         * at the first connection is picked up by the next one. A start_unknown answer on a process
         * that is still running is never memoized (ancestry_is_memoizable()). Every routing decision is cached
         * per connection by the router, so an answer does not change for a connection either way.
         *
         * @param row_created The socket row's creation timestamp (liCreateTimestamp), or 0: a
         *        process created after it does not own the row (resolve_owner()).
         * @return Never null. stop is owner_unknown when the owner could not be identified.
         */
        [[nodiscard]] std::shared_ptr<const process_ancestry> owner_ancestry(const std::uint32_t pid,
            const std::int64_t row_created = 0)
        {
            const bool live_session = running();
            const std::uint64_t create_time = resolve_owner(pid, live_session, row_created);
            if (create_time == 0)
                return unknown_owner();

            const memo_key key{ pid, create_time };
            {
                std::shared_lock lock(memo_mutex_);
                if (const auto it = memo_.find(key); it != memo_.end())
                    return it->second;
            }

            process_ancestry ancestry;
            std::size_t queries = 0;
            std::size_t confirmations = 0;
            std::vector<std::pair<std::uint32_t, std::uint64_t>> confirmed;
            for (;;)
            {
                {
                    std::shared_lock lock(tree_mutex_);
                    ancestry = tree_.ancestors_of(pid, create_time);
                }
                if (!live_session)
                    break;

                if (confirm_ancestors(ancestry, confirmed, confirmations))
                    continue; // a newer holder of an ancestor's ID was recorded: walk again

                const bool missing = ancestry.stop == ancestry_stop::parent_unknown;
                const bool reused = ancestry.stop == ancestry_stop::pid_reuse;
                if ((!missing && !reused) || queries >= max_sync_queries)
                    break;
                ++queries;
                if (reused && tree_contains_holder(ancestry.missing_parent_pid))
                    break; // the ID's current holder is already known: querying adds nothing
                const auto parent_time = query_and_record(ancestry.missing_parent_pid);
                if (!parent_time || *parent_time > ancestry.missing_parent_child_create_time)
                    break; // gone, or the ID now belongs to a process created after the child
            }

            auto answer = std::make_shared<const process_ancestry>(std::move(ancestry));
            if (!ancestry_is_memoizable(*answer, settled(create_time)))
                return answer;

            std::unique_lock lock(memo_mutex_);
            if (memo_.size() >= memo_limit)
                return answer; // housekeeping prunes exited owners
            const auto [it, inserted] = memo_.try_emplace(key, std::move(answer));
            if (inserted)
                memoized_.fetch_add(1, std::memory_order_relaxed);
            return it->second;
        }

        [[nodiscard]] counters get_counters() const noexcept
        {
            counters c;
            c.starts = starts_.load(std::memory_order_relaxed);
            c.stops = stops_.load(std::memory_order_relaxed);
            c.parse_failures = parse_failures_.load(std::memory_order_relaxed);
            c.sync_queries = sync_queries_.load(std::memory_order_relaxed);
            c.sync_failures = sync_failures_.load(std::memory_order_relaxed);
            c.reconciles = reconciles_.load(std::memory_order_relaxed);
            c.memoized = memoized_.load(std::memory_order_relaxed);
            c.events_lost = events_lost_.load(std::memory_order_relaxed);
            c.realtime_buffers_lost = realtime_buffers_lost_.load(std::memory_order_relaxed);
            return c;
        }

    private:
        // {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}: Microsoft-Windows-Kernel-Process
        static constexpr GUID kernel_process_provider =
            { 0x22FB2CD6, 0x0E7B, 0x422B, { 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16 } };
        static constexpr ULONGLONG keyword_process = 0x10;           // WINEVENT_KEYWORD_PROCESS
        static constexpr USHORT event_process_start = 1;
        static constexpr USHORT event_process_stop = 2;
        static constexpr ULONG independent_session_mode = 0x08000000; // EVENT_TRACE_INDEPENDENT_SESSION_MODE
        static constexpr ULONG use_ms_flush_timer = 0x00000010;       // EVENT_TRACE_USE_MS_FLUSH_TIMER
        static constexpr ULONG filter_type_event_id = 0x80000200;     // EVENT_FILTER_TYPE_EVENT_ID
        static constexpr ULONG flush_timer_ms = 50;
        static constexpr std::size_t max_sync_queries = 8;
        /// GetProcessTimes calls one walk may spend confirming ancestors (ancestor_needs_confirmation()).
        static constexpr std::size_t max_ancestor_confirmations = 16;
        /// How long after its exit the newest generation of a PID is still taken as the owner of a
        /// socket row when no process holds the ID (see resolve_owner_generation()).
        static constexpr process_tree::clock::duration exited_owner_grace = std::chrono::seconds(60);
        static constexpr std::chrono::seconds negative_cache_ttl{ 2 };
        static constexpr std::size_t negative_cache_limit = 4096;
        static constexpr std::chrono::seconds housekeeping_interval{ 30 };
        static constexpr std::chrono::minutes reconcile_interval{ 5 };
        static constexpr std::size_t memo_limit = 65536;
        static constexpr std::uint64_t memo_settle_time = 5ull * 10'000'000; // 5 s in FILETIME ticks

        struct memo_key
        {
            std::uint32_t pid;
            std::uint64_t create_time;
            friend bool operator==(const memo_key&, const memo_key&) = default;
        };
        struct memo_key_hash
        {
            std::size_t operator()(const memo_key& k) const noexcept
            {
                return std::hash<std::uint64_t>{}(k.create_time ^ (static_cast<std::uint64_t>(k.pid) << 40));
            }
        };
        static constexpr std::chrono::seconds device_map_refresh_interval{ 10 };

        struct properties_deleter
        {
            void operator()(EVENT_TRACE_PROPERTIES* p) const noexcept { ::operator delete(p); }
        };
        using properties_ptr = std::unique_ptr<EVENT_TRACE_PROPERTIES, properties_deleter>;

        static properties_ptr make_properties()
        {
            constexpr std::size_t name_chars = 1024;
            const std::size_t size = sizeof(EVENT_TRACE_PROPERTIES) + 2 * name_chars * sizeof(wchar_t);
            auto* raw = static_cast<EVENT_TRACE_PROPERTIES*>(::operator new(size));
            std::memset(raw, 0, size);
            raw->Wnode.BufferSize = static_cast<ULONG>(size);
            raw->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
            raw->LogFileNameOffset = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) + name_chars * sizeof(wchar_t));
            return properties_ptr(raw);
        }

        /// OpenTrace's failure value. INVALID_PROCESSTRACE_HANDLE is
        /// (TRACEHANDLE)INVALID_HANDLE_VALUE, all bits set; a 32-bit process on Windows Vista and
        /// later can also get 0x00000000FFFFFFFF (the 32-bit INVALID_HANDLE_VALUE zero-extended),
        /// so both are failures there.
        static bool is_invalid_processtrace_handle(const TRACEHANDLE handle) noexcept
        {
            if (handle == static_cast<TRACEHANDLE>(~0ull))
                return true;
#ifndef _WIN64
            if (handle == static_cast<TRACEHANDLE>(0x00000000FFFFFFFFull))
                return true;
#endif
            return false;
        }

        static std::shared_ptr<const process_ancestry> unknown_owner()
        {
            static const auto unknown = std::make_shared<const process_ancestry>();
            return unknown;
        }

        /// Whether a process created at @p create_time (FILETIME ticks) is older than memo_settle_time.
        static bool settled(const std::uint64_t create_time) noexcept
        {
            FILETIME now{};
            GetSystemTimeAsFileTime(&now);
            const std::uint64_t ticks = filetime_ticks(now);
            return ticks > create_time && ticks - create_time >= memo_settle_time;
        }

        static std::string stats_text(const process_tree::statistics& t)
        {
            return std::to_string(t.nodes) + " nodes, " + std::to_string(t.tombstones) + " exited (" +
                std::to_string(t.kept_tombstones) + " kept for running descendants), " +
                std::to_string(t.evicted_tombstones) + " exited evicted (" +
                std::to_string(t.evicted_referenced_tombstones) + " still needed by a running descendant), " +
                std::to_string(t.dropped_starts) + " starts dropped at the size limit, " +
                std::to_string(t.absent_exits) + " lost exits found by a snapshot, " +
                std::to_string(t.unknown_time_removed) + " entries without a creation time replaced";
        }

        bool acquire_instance_guard()
        {
            // SYSTEM and Administrators only, on the namespace and on the mutex inside it.
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            SECURITY_ATTRIBUTES attributes{ sizeof(attributes), nullptr, FALSE };
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1,
                    &descriptor, nullptr))
                attributes.lpSecurityDescriptor = descriptor;
            const auto free_descriptor = [&] { if (descriptor != nullptr) { LocalFree(descriptor); descriptor = nullptr; } };

            const auto fail = [&](const std::string& why)
            {
                free_descriptor();
                release_instance_guard();
                warn_disabled(why);
                return false;
            };
            const auto guard_error = [](const DWORD error)
            {
                return error == ERROR_ACCESS_DENIED
                    ? std::string("the single-instance guard needs administrator rights (the Administrators group must "
                                  "be enabled in the process token)")
                    : "the single-instance guard could not be created (error " + std::to_string(error) + ")";
            };

            // The boundary descriptor: the Administrators SID.
            HANDLE boundary = CreateBoundaryDescriptorW(instance_boundary_name, 0);
            if (boundary == nullptr)
                return fail(guard_error(GetLastError()));
            std::uint8_t sid[SECURITY_MAX_SID_SIZE]{};
            DWORD sid_size = sizeof(sid);
            if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &sid_size) ||
                !AddSIDToBoundaryDescriptor(&boundary, sid))
            {
                const DWORD error = GetLastError();
                DeleteBoundaryDescriptor(boundary);
                return fail(guard_error(error));
            }

            // Create the namespace, or open it when it exists (another engine, or one that the
            // last stop() in this process could not destroy). It can be destroyed between the
            // two calls, so a failed open is retried as a create.
            DWORD error = ERROR_SUCCESS;
            DWORD create_error = ERROR_SUCCESS;
            for (int attempt = 0; attempt < 3 && guard_namespace_ == nullptr; ++attempt)
            {
                guard_namespace_ = CreatePrivateNamespaceW(&attributes, boundary, instance_namespace_alias);
                if (guard_namespace_ != nullptr)
                {
                    guard_namespace_created_ = true;
                    break;
                }
                create_error = GetLastError();
                error = create_error;
                if (error != ERROR_ALREADY_EXISTS)
                    break;
                guard_namespace_ = OpenPrivateNamespaceW(boundary, instance_namespace_alias);
                if (guard_namespace_ != nullptr)
                    break;
                error = GetLastError();
            }
            DeleteBoundaryDescriptor(boundary);
            if (guard_namespace_ == nullptr)
            {
                if (create_error == ERROR_ALREADY_EXISTS && error != create_error)
                {
                    return fail("the single-instance namespace already exists and could not be opened "
                        "(CreatePrivateNamespace error " + std::to_string(create_error) +
                        ", OpenPrivateNamespace error " + std::to_string(error) + ")");
                }
                return fail(guard_error(error != ERROR_SUCCESS ? error : create_error));
            }

            const HANDLE mutex = CreateMutexW(&attributes, FALSE, instance_mutex_name);
            error = GetLastError();
            free_descriptor();
            if (mutex == nullptr)
                return fail(guard_error(error));
            if (error == ERROR_ALREADY_EXISTS)
            {
                // Its existence is the signal (its ownership is not used, so no thread affinity).
                CloseHandle(mutex);
                return fail("another ProxiFyre engine is already tracking processes on this system (the guard " +
                    tools::strings::to_string(instance_mutex_name) + " exists); its ETW session is left alone");
            }
            instance_guard_ = mutex;
            return true;
        }

        /// Closes the mutex, then the namespace; the namespace is destroyed when this engine
        /// created it, so the next start in this process, or in another, creates it again.
        /// A theoretical race (another engine opening the namespace in the microseconds between
        /// this close of the mutex and the destroy) is accepted: it needs two engines, and the
        /// destroyed namespace would then be unreachable by name. There is no API to detect
        /// another handle, so the destroy cannot be skipped only in that case.
        void release_instance_guard() noexcept
        {
            if (instance_guard_ != nullptr)
            {
                CloseHandle(instance_guard_);
                instance_guard_ = nullptr;
            }
            if (guard_namespace_ != nullptr)
            {
                ClosePrivateNamespace(guard_namespace_, guard_namespace_created_ ? PRIVATE_NAMESPACE_FLAG_DESTROY : 0);
                guard_namespace_ = nullptr;
                guard_namespace_created_ = false;
            }
        }

        /// Stops the session, closes the consumer, and joins its thread.
        void cleanup_session() noexcept
        {
            stop_session();
            if (consumer_open_)
            {
                CloseTrace(consumer_handle_);
                consumer_open_ = false;
            }
            if (consumer_thread_.joinable())
                consumer_thread_.join();
        }

        static std::string status_text(const ULONG status)
        {
            switch (status)
            {
            case ERROR_ACCESS_DENIED:
                return "access denied: ETW sessions need administrator rights (or membership in Performance Log Users)";
            case ERROR_NO_SYSTEM_RESOURCES:
                return "the system-wide limit of ETW sessions is reached";
            case ERROR_ALREADY_EXISTS:
                return "a session with this name is still running and could not be stopped";
            default:
                return "error " + std::to_string(status);
            }
        }

        void warn_disabled(const std::string& reason)
        {
            NETLIB_LOG(log_level::warning,
                "Child-process inheritance (includeChildren) is DISABLED: {}. Processes are still matched by their own "
                "name and path, and all other rules work; only children and helpers of includeChildren rules are not "
                "routed through their parent's proxy.",
                reason);
        }

        bool start_session()
        {
            // Prefer a 50 ms flush timer, so a child's ProcessStart normally arrives before its
            // first connection; if Windows does not keep the millisecond flag, FlushTimer would be
            // read as seconds, so the session is restarted with a 1 s timer.
            for (const bool ms_timer : { true, false })
            {
                auto props = make_properties();
                props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                props->Wnode.ClientContext = 1; // QPC timestamps
                props->BufferSize = 16;         // KB; process events are small and infrequent
                props->MinimumBuffers = 4;
                props->MaximumBuffers = 32;
                props->FlushTimer = ms_timer ? flush_timer_ms : 1;
                props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | independent_session_mode |
                    (ms_timer ? use_ms_flush_timer : 0);

                TRACEHANDLE handle = 0;
                const ULONG status = StartTraceW(&handle, session_name, props.get());
                if (status != ERROR_SUCCESS)
                {
                    warn_disabled("the ETW session " + tools::strings::to_string(session_name) +
                        " could not be started (" + status_text(status) + ")");
                    return false;
                }
                session_handle_ = handle;

                // Windows 7 accepts the request but silently clears INDEPENDENT_SESSION_MODE, so
                // the mode is read back. Without it, a failed write to this session would also
                // make the provider's event fail in every other session it is enabled in (for
                // example a security product's), so the session is not used.
                auto query = make_properties();
                const ULONG query_status =
                    ControlTraceW(session_handle_, nullptr, query.get(), EVENT_TRACE_CONTROL_QUERY);
                if (query_status != ERROR_SUCCESS)
                {
                    stop_session();
                    warn_disabled("the ETW session could not be queried (" + status_text(query_status) + ")");
                    return false;
                }
                if ((query->LogFileMode & independent_session_mode) == 0)
                {
                    stop_session();
                    warn_disabled("this Windows version does not keep independent ETW sessions "
                        "(EVENT_TRACE_INDEPENDENT_SESSION_MODE; Windows 8.1 or later is required)");
                    return false;
                }
                if (!ms_timer || (query->LogFileMode & use_ms_flush_timer) != 0)
                    return true;

                stop_session();
                NETLIB_LOG(log_level::info,
                    "Process tree: the millisecond ETW flush timer is not available; using a 1 second timer");
            }
            return false;
        }

        bool enable_provider()
        {
            // EVENT_FILTER_EVENT_ID: BOOLEAN FilterIn; UCHAR Reserved; USHORT Count; USHORT Events[Count]
            std::uint8_t filter[4 + 2 * sizeof(USHORT)]{};
            filter[0] = TRUE;
            const USHORT count = 2;
            const USHORT ids[2] = { event_process_start, event_process_stop };
            std::memcpy(&filter[2], &count, sizeof(count));
            std::memcpy(&filter[4], ids, sizeof(ids));

            EVENT_FILTER_DESCRIPTOR descriptor{};
            descriptor.Ptr = reinterpret_cast<ULONGLONG>(filter);
            descriptor.Size = sizeof(filter);
            descriptor.Type = filter_type_event_id;

            ENABLE_TRACE_PARAMETERS parameters{};
            parameters.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
            parameters.EnableFilterDesc = &descriptor;
            parameters.FilterDescCount = 1;

            ULONG status = EnableTraceEx2(session_handle_, &kernel_process_provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION, keyword_process, 0, 0, &parameters);
            event_id_filter_ = status == ERROR_SUCCESS;
            if (status != ERROR_SUCCESS)
            {
                // The keyword alone also delivers the provider's other process events (a few per
                // process); they are ignored by ID.
                ENABLE_TRACE_PARAMETERS plain{};
                plain.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
                status = EnableTraceEx2(session_handle_, &kernel_process_provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION, keyword_process, 0, 0, &plain);
            }
            if (status != ERROR_SUCCESS)
            {
                warn_disabled("the Kernel-Process ETW provider could not be enabled (" + status_text(status) + ")");
                return false;
            }
            return true;
        }

        bool start_consumer()
        {
            EVENT_TRACE_LOGFILEW logfile{};
            logfile.LoggerName = const_cast<LPWSTR>(session_name);
            logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.EventRecordCallback = &process_tree_tracker::event_record_callback;
            logfile.Context = this;

            const TRACEHANDLE handle = OpenTraceW(&logfile);
            if (is_invalid_processtrace_handle(handle))
            {
                warn_disabled("the ETW session could not be opened for reading (" + status_text(GetLastError()) + ")");
                return false;
            }
            consumer_handle_ = handle;
            consumer_open_ = true;

            consumer_thread_ = std::thread([this, handle = consumer_handle_]
            {
                TRACEHANDLE h = handle;
                const ULONG status = ProcessTrace(&h, 1, nullptr, nullptr);
                if (!stopping_.load())
                {
                    running_.store(false, std::memory_order_release);
                    warn_disabled("the ETW session stopped unexpectedly (ProcessTrace returned " +
                        std::to_string(status) + "; was it stopped by another tool?)");
                }
            });
            return true;
        }

        void stop_session() noexcept
        {
            if (session_handle_ == 0)
                return;
            auto props = make_properties();
            const ULONG status = ControlTraceW(session_handle_, nullptr, props.get(), EVENT_TRACE_CONTROL_STOP);
            session_handle_ = 0;
            if (status != ERROR_SUCCESS && status != ERROR_MORE_DATA && status != ERROR_WMI_INSTANCE_NOT_FOUND)
            {
                NETLIB_LOG(log_level::warning,
                    "Process tree: stopping the ETW session {} returned {}; the next start stops it by name",
                    tools::strings::to_string(session_name), status);
            }
        }

        void query_session_counters()
        {
            if (session_handle_ == 0)
                return;
            auto props = make_properties();
            if (ControlTraceW(session_handle_, nullptr, props.get(), EVENT_TRACE_CONTROL_QUERY) != ERROR_SUCCESS)
                return;
            const unsigned long lost = props->EventsLost;
            const unsigned long buffers = props->RealTimeBuffersLost;
            const unsigned long previous_lost = events_lost_.exchange(lost, std::memory_order_relaxed);
            const unsigned long previous_buffers = realtime_buffers_lost_.exchange(buffers, std::memory_order_relaxed);
            if (lost > previous_lost || buffers > previous_buffers)
            {
                NETLIB_LOG(log_level::warning,
                    "Process tree: ETW reports {} lost events and {} lost real-time buffers so far; children whose "
                    "start was lost and whose parents already exited go direct",
                    lost, buffers);
            }
        }

        // -------------------------------------------------------------------------------------
        // Event decoding (TDH by property name, so no layout of any event version is assumed)
        // -------------------------------------------------------------------------------------

        static bool read_property(const PEVENT_RECORD record, const wchar_t* name, void* out, const ULONG out_size)
        {
            PROPERTY_DATA_DESCRIPTOR descriptor{};
            descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
            descriptor.ArrayIndex = ULONG_MAX;
            ULONG size = 0;
            if (TdhGetPropertySize(record, 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS || size != out_size)
                return false;
            return TdhGetProperty(record, 0, nullptr, 1, &descriptor, size, static_cast<PBYTE>(out)) == ERROR_SUCCESS;
        }

        static bool read_string_property(const PEVENT_RECORD record, const wchar_t* name, std::wstring& out)
        {
            PROPERTY_DATA_DESCRIPTOR descriptor{};
            descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
            descriptor.ArrayIndex = ULONG_MAX;
            ULONG size = 0;
            if (TdhGetPropertySize(record, 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS || size == 0 ||
                size > 65536)
                return false;
            std::vector<wchar_t> text(size / sizeof(wchar_t) + 1, L'\0');
            if (TdhGetProperty(record, 0, nullptr, 1, &descriptor, size, reinterpret_cast<PBYTE>(text.data())) !=
                ERROR_SUCCESS)
                return false;
            out.assign(text.data());
            return true;
        }

        static std::uint64_t filetime_ticks(const FILETIME& ft) noexcept
        {
            return (static_cast<std::uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
        }

        static void WINAPI event_record_callback(const PEVENT_RECORD record)
        {
            auto* self = static_cast<process_tree_tracker*>(record->UserContext);
            if (self == nullptr || !IsEqualGUID(record->EventHeader.ProviderId, kernel_process_provider))
                return;
            try
            {
                switch (record->EventHeader.EventDescriptor.Id)
                {
                case event_process_start:
                    self->on_process_start(record);
                    break;
                case event_process_stop:
                    self->on_process_stop(record);
                    break;
                default:
                    break;
                }
            }
            catch (...)
            {
                // std::bad_alloc while recording: the event is dropped like a lost one.
                self->parse_failures_.fetch_add(1, std::memory_order_relaxed);
            }
        }

        void on_process_start(const PEVENT_RECORD record)
        {
            starts_.fetch_add(1, std::memory_order_relaxed);
            ULONG pid = 0;
            ULONG parent = 0;
            FILETIME created{};
            if (!read_property(record, L"ProcessID", &pid, sizeof(pid)) ||
                !read_property(record, L"ParentProcessID", &parent, sizeof(parent)) ||
                !read_property(record, L"CreateTime", &created, sizeof(created)))
            {
                parse_failures_.fetch_add(1, std::memory_order_relaxed);
                return;
            }

            process_start_record start{ pid, filetime_ticks(created), parent, {}, {} };
            std::wstring image;
            if (read_string_property(record, L"ImageName", image))
            {
                image = tools::strings::to_upper_invariant(std::move(image));
                start.path = to_win32_path(image);
                start.name = std::wstring(file_name_of(image));
                if (start.path.empty())
                    start.path = query_started_path(pid, start.create_time);
            }

            std::unique_lock lock(tree_mutex_);
            tree_.record_start(start, process_tree::clock::now());
        }

        void on_process_stop(const PEVENT_RECORD record)
        {
            stops_.fetch_add(1, std::memory_order_relaxed);
            ULONG pid = 0;
            if (!read_property(record, L"ProcessID", &pid, sizeof(pid)))
            {
                parse_failures_.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            FILETIME created{};
            FILETIME exited{};
            const std::uint64_t create_time =
                read_property(record, L"CreateTime", &created, sizeof(created)) ? filetime_ticks(created) : 0;
            const std::uint64_t exit_time =
                read_property(record, L"ExitTime", &exited, sizeof(exited)) ? filetime_ticks(exited) : 0;

            std::unique_lock lock(tree_mutex_);
            tree_.record_exit(pid, create_time, exit_time, process_tree::clock::now());
        }

        // -------------------------------------------------------------------------------------
        // NT device paths
        // -------------------------------------------------------------------------------------

        void refresh_device_map()
        {
            std::vector<device_drive_mapping> devices;
            wchar_t target[1024];
            for (wchar_t letter = L'A'; letter <= L'Z'; ++letter)
            {
                const wchar_t drive[3] = { letter, L':', L'\0' };
                if (QueryDosDeviceW(drive, target, static_cast<DWORD>(std::size(target))) == 0)
                    continue;
                std::wstring device(target); // the first string of the MULTI_SZ result
                // A SUBST drive maps to "\??\C:\folder"; keep the real drive's name for its files.
                if (device.empty() || device.starts_with(L"\\??\\"))
                    continue;
                devices.push_back({ tools::strings::to_upper_invariant(std::move(device)), std::wstring(drive) });
            }
            std::unique_lock lock(device_map_mutex_);
            devices_ = std::move(devices);
            device_map_refreshed_ = std::chrono::steady_clock::now();
        }

        std::wstring to_win32_path(const std::wstring& nt_path)
        {
            {
                std::shared_lock lock(device_map_mutex_);
                if (auto path = nt_path_to_win32(nt_path, devices_); !path.empty())
                    return path;
                if (std::chrono::steady_clock::now() - device_map_refreshed_ < device_map_refresh_interval)
                    return {};
            }
            // A volume mounted after the map was built (for example a USB drive).
            refresh_device_map();
            std::shared_lock lock(device_map_mutex_);
            return nt_path_to_win32(nt_path, devices_);
        }

        // -------------------------------------------------------------------------------------
        // Snapshot seed and synchronous queries
        // -------------------------------------------------------------------------------------

        /**
         * @brief The Win32 image path of a process that just started, asked from the process
         *        itself, for an NT path the device map does not convert: a volume mounted within
         *        device_map_refresh_interval of the last refresh (the map is not rebuilt for it),
         *        or one without a drive letter. Empty when the process cannot be opened or the ID
         *        holds another process.
         */
        static std::wstring query_started_path(const DWORD pid, const std::uint64_t create_time)
        {
            std::uint64_t actual = 0;
            std::wstring path;
            if (create_time == 0 || !query_process(pid, actual, path) || actual != create_time)
                return {};
            return path;
        }

        /// Creation time and Win32 image path of a live process; false when it cannot be opened.
        static bool query_process(const DWORD pid, std::uint64_t& create_time, std::wstring& path)
        {
            return query_process_error(pid, create_time, path) == ERROR_SUCCESS;
        }

        /// A process's parent ID as read through the handle that identified the process.
        struct parent_read
        {
            DWORD pid{};
            bool ok{};
        };

        /// query_process() with the OpenProcess/GetProcessTimes error, or ERROR_SUCCESS. With
        /// @p parent the parent ID is read through the same handle, so the creation time, the
        /// path and the parent all belong to one process even when its ID is reused meanwhile.
        static DWORD query_process_error(const DWORD pid, std::uint64_t& create_time, std::wstring& path,
            parent_read* parent = nullptr)
        {
            const process_tree_detail::scoped_handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
            if (!process)
                return GetLastError();
            FILETIME created{}, exited{}, kernel{}, user{};
            const bool times = GetProcessTimes(process.get(), &created, &exited, &kernel, &user) != FALSE;
            const DWORD times_error = times ? ERROR_SUCCESS : GetLastError();
            // A path longer than the first buffer (deep folders) must not make the process unidentifiable.
            const HANDLE raw = process.get();
            std::wstring image = read_growing_string([raw](wchar_t* buffer, std::uint32_t& length) -> std::uint32_t
                {
                    DWORD size = length;
                    if (QueryFullProcessImageNameW(raw, 0, buffer, &size))
                    {
                        length = size;
                        return 0;
                    }
                    const DWORD error = GetLastError();
                    return error == 0 ? ERROR_GEN_FAILURE : error;
                });
            if (!times)
                return times_error == ERROR_SUCCESS ? ERROR_GEN_FAILURE : times_error;
            create_time = filetime_ticks(created);
            path = tools::strings::to_upper_invariant(std::move(image));
            if (parent != nullptr)
                *parent = read_parent_pid(process.get(), pid, create_time);
            return ERROR_SUCCESS;
        }

        /// The parent process ID of the process @p process (ProcessBasicInformation); not ok when it cannot be read.
        /// A handle with more rights is opened only when the limited one is refused, and is used only
        /// if it holds the same process (@p create_time).
        static parent_read read_parent_pid(const HANDLE process, const DWORD pid, const std::uint64_t create_time)
        {
            // Layout of PROCESS_BASIC_INFORMATION spelled out locally: the Windows SDK names the parent field
            // Reserved3 while other headers name it InheritedFromUniqueProcessId.
            struct basic_information
            {
                LONG exit_status;
                PVOID peb_base_address;
                ULONG_PTR affinity_mask;
                LONG base_priority;
                ULONG_PTR unique_process_id;
                ULONG_PTR inherited_from_unique_process_id;
            };
            using nt_query_information_process_t = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            constexpr ULONG process_basic_information = 0; // ProcessBasicInformation
            static const auto query = []() -> nt_query_information_process_t
            {
                const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                return ntdll == nullptr ? nullptr : reinterpret_cast<nt_query_information_process_t>(
                    reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQueryInformationProcess")));
            }();
            if (query == nullptr)
                return {};

            basic_information info{};
            ULONG returned = 0;
            if (query(process, process_basic_information, &info, sizeof(info), &returned) >= 0) // NT_SUCCESS
                return { static_cast<DWORD>(info.inherited_from_unique_process_id), true };

            const process_tree_detail::scoped_handle full(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid));
            if (!full)
                return {};
            FILETIME created{}, exited{}, kernel{}, user{};
            if (GetProcessTimes(full.get(), &created, &exited, &kernel, &user) == FALSE ||
                filetime_ticks(created) != create_time)
                return {}; // the ID is held by another process now
            info = {};
            returned = 0;
            if (query(full.get(), process_basic_information, &info, sizeof(info), &returned) >= 0)
                return { static_cast<DWORD>(info.inherited_from_unique_process_id), true };
            return {};
        }

        /// Process ID, parent ID, creation time, and image path of every process (Toolhelp32).
        bool snapshot_records(std::vector<process_start_record>& records)
        {
            // Read before the snapshot: an entry whose ID is held, when it is opened below, by a
            // process created after this was reused in between (snapshot_entry_is_consistent()).
            const std::uint64_t snapshot_time = now_filetime();
            const process_tree_detail::scoped_handle snapshot_handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
            if (!snapshot_handle)
                return false;
            const HANDLE snapshot = snapshot_handle.get();

            PROCESSENTRY32W entry{};
            entry.dwSize = sizeof(entry);
            for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry))
            {
                process_start_record record{ entry.th32ProcessID, 0, entry.th32ParentProcessID,
                    tools::strings::to_upper_invariant(entry.szExeFile), {} };
                // A process that cannot be opened keeps creation time 0: it is never accepted as a
                // parent, so a reused ID cannot be mistaken for it. A later event, query, or
                // snapshot with the creation time replaces it.
                if (entry.th32ProcessID != 0 && entry.th32ProcessID != 4)
                    query_process(entry.th32ProcessID, record.create_time, record.path);
                // The process listed exited and its ID was given to a new one before it was opened:
                // the snapshot's parent and name are not the new process's. Its ProcessStart (the
                // session is already running) records it; the old process is treated as absent.
                if (!snapshot_entry_is_consistent(record.create_time, snapshot_time))
                    continue;
                records.push_back(std::move(record));
            }
            return true;
        }

        void seed()
        {
            std::vector<process_start_record> records;
            if (!snapshot_records(records))
            {
                NETLIB_LOG(log_level::warning,
                    "Process tree: the process snapshot failed ({}); processes started before ProxiFyre are learned "
                    "when they first connect",
                    GetLastError());
                return;
            }

            const auto now = process_tree::clock::now();
            std::unique_lock lock(tree_mutex_);
            for (const auto& record : records)
                tree_.record_start(record, now);
        }

        /**
         * @brief Repairs the tree after lost events: records every running process (adding the
         *        ones whose start was lost) and marks processes recorded before the snapshot
         *        but no longer running as exited (their stop was lost).
         */
        void reconcile()
        {
            const auto taken = process_tree::clock::now();
            std::vector<process_start_record> records;
            if (!snapshot_records(records))
                return;
            reconciles_.fetch_add(1, std::memory_order_relaxed);

            std::unordered_set<std::uint32_t> running;
            running.reserve(records.size());
            for (const auto& record : records)
                running.insert(record.pid);

            std::size_t marked;
            {
                const auto now = process_tree::clock::now();
                std::unique_lock lock(tree_mutex_);
                for (const auto& record : records)
                    tree_.record_start(record, now);
                marked = tree_.mark_absent_exited(running, taken, now);
            }
            if (marked != 0)
                NETLIB_LOG(log_level::debug, "Process tree: a snapshot found {} processes whose exit was not reported",
                    marked);
        }

        /**
         * @brief Confirms the walk's ancestors that the tree may hold stale (see
         *        ancestor_needs_confirmation()), nearest first, each (PID, creation time) once per
         *        owner_ancestry() call and at most max_ancestor_confirmations in total.
         * @return true when another process held an ancestor's ID when its child was created and
         *         was recorded, so the walk must be repeated.
         */
        bool confirm_ancestors(const process_ancestry& ancestry,
            std::vector<std::pair<std::uint32_t, std::uint64_t>>& confirmed, std::size_t& confirmations)
        {
            std::uint64_t child_create_time = ancestry.owner_create_time;
            for (const auto& ancestor : ancestry.ancestors)
            {
                const std::uint64_t child = child_create_time;
                child_create_time = ancestor.create_time;
                if (!ancestor_needs_confirmation(ancestor))
                    continue;
                const std::pair key{ ancestor.pid, ancestor.create_time };
                if (std::find(confirmed.begin(), confirmed.end(), key) != confirmed.end())
                    continue;
                if (confirmations >= max_ancestor_confirmations)
                    return false;
                ++confirmations;
                confirmed.push_back(key);

                std::uint64_t holder = 0;
                const DWORD error = query_create_time(ancestor.pid, holder);
                if (confirm_ancestor(ancestor.create_time, child, error, holder) != ancestor_confirmation::replaced)
                    continue;
                // The ancestor exited before its child was created (its ProcessStop is in flight or
                // was lost); the process holding the ID now is the parent. Recording it marks the
                // stale generation exited.
                if (const auto recorded = query_and_record(ancestor.pid); recorded && *recorded == holder)
                    return true;
                return false; // the holder could not be recorded: keep the answer as it is
            }
            return false;
        }

        /// Whether the process holding @p pid now is already in the tree (one GetProcessTimes call).
        bool tree_contains_holder(const std::uint32_t pid)
        {
            std::uint64_t holder = 0;
            if (query_create_time(pid, holder) != ERROR_SUCCESS || holder == 0)
                return false;
            std::shared_lock lock(tree_mutex_);
            return tree_.contains(pid, holder);
        }

        /**
         * @brief The creation time of the socket owner @p pid, or 0 when it is not known.
         *
         * While the session runs: a newest generation that is live in the tree is the owner,
         * confirmed with one GetProcessTimes call (also on a memo hit) so a ProcessStop still
         * in flight, or lost, cannot make a new holder of the ID walk as the old one. The cost
         * is one syscall per new connection, not per packet: an open connection keeps the
         * decision already stored on its row. When the confirmation fails, resolve_owner_generation()
         * decides: a process that exited a moment ago (no process holds the ID) is still the owner
         * of its row, a protected process that cannot be opened keeps the tree's answer, and any
         * other failure leaves the owner unknown instead of trusting a possibly reused ID. An
         * unknown newest generation, or another holder, is queried and recorded. After the session was lost, exits are not seen, so the creation time
         * always comes from Windows (again one syscall per new connection); a short cache is not
         * trusted, so a reused PID cannot be walked as the previous holder.
         *
         * A socket row created before the process found this way (holder_postdates_row()) belongs
         * to an earlier holder of the ID: the tree's generation at the row's creation, or unknown.
         */
        std::uint64_t resolve_owner(const std::uint32_t pid, const bool live_session, const std::int64_t row_created)
        {
            if (pid == 0 || pid == 4)
                return 0;
            const std::uint64_t owner = live_session ? resolve_owner_holder(pid) : resolve_owner_unmonitored(pid);
            if (owner == 0 || !holder_postdates_row(owner, row_created, now_filetime()))
                return owner;
            // The process holding the ID was created after the socket row: the row's owner exited
            // and its ID was reused before the row's first packet was routed. The tree's generation
            // that existed when the row was created owns it; without one the owner is unknown.
            std::shared_lock lock(tree_mutex_);
            return tree_.generation_at(pid, static_cast<std::uint64_t>(row_created)).value_or(0);
        }

        static std::uint64_t now_filetime() noexcept
        {
            FILETIME now{};
            GetSystemTimeAsFileTime(&now);
            return filetime_ticks(now);
        }

        /// The creation time of the process the tree or Windows takes as holding @p pid (see resolve_owner()).
        std::uint64_t resolve_owner_holder(const std::uint32_t pid)
        {

            auto state = process_tree::pid_state::unknown;
            bool recent_exit = false;
            std::uint64_t tree_time = 0;
            {
                std::shared_lock lock(tree_mutex_);
                state = tree_.newest_state(pid);
                if (state != process_tree::pid_state::unknown)
                {
                    if (const auto time = tree_.newest_create_time(pid); time)
                        tree_time = *time;
                    recent_exit = tree_.recently_exited_create_time(pid, process_tree::clock::now(),
                        exited_owner_grace).has_value();
                }
            }
            if (tree_time == 0)
                return query_and_record(pid).value_or(0);

            std::uint64_t actual = 0;
            const DWORD error = query_create_time(pid, actual);
            switch (resolve_owner_generation(state, recent_exit, error, actual == tree_time))
            {
            case owner_resolution::use_tree:
                return tree_time;
            case owner_resolution::unknown:
                return 0;
            case owner_resolution::query_new:
                break;
            }
            // The ID belongs to a newer process than the tree's newest generation.
            return query_and_record(pid).value_or(0);
        }

        /// The owner's creation time when the tree no longer learns (see resolve_owner()).
        std::uint64_t resolve_owner_unmonitored(const std::uint32_t pid)
        {
            if (negative_cached(pid))
                return 0;
            std::uint64_t time = 0;
            const DWORD error = query_create_time(pid, time);
            if (error != ERROR_SUCCESS || time == 0)
            {
                // Not "no such process": a new holder of the ID may connect at once.
                if (negative_cache_query_failure(error))
                    note_failed_query(pid);
                return 0;
            }
            return time;
        }

        /// The creation time of the process holding @p pid; ERROR_SUCCESS or the OpenProcess/GetProcessTimes error.
        static DWORD query_create_time(const std::uint32_t pid, std::uint64_t& create_time)
        {
            const process_tree_detail::scoped_handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
            if (!process)
                return GetLastError();
            FILETIME created{}, exited{}, kernel{}, user{};
            const BOOL ok = GetProcessTimes(process.get(), &created, &exited, &kernel, &user);
            const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
            if (ok)
                create_time = filetime_ticks(created);
            return error;
        }

        void note_failed_query(const std::uint32_t pid)
        {
            std::scoped_lock lock(negative_mutex_);
            if (failed_queries_.size() >= negative_cache_limit)
                failed_queries_.clear();
            failed_queries_[pid] = std::chrono::steady_clock::now();
        }

        bool negative_cached(const std::uint32_t pid)
        {
            const auto now = std::chrono::steady_clock::now();
            std::scoped_lock lock(negative_mutex_);
            if (const auto it = failed_queries_.find(pid); it != failed_queries_.end())
            {
                if (now - it->second < negative_cache_ttl)
                    return true;
                failed_queries_.erase(it);
            }
            return false;
        }

        /// Queries the live process @p pid and records it; its creation time, or none.
        std::optional<std::uint64_t> query_and_record(const std::uint32_t pid)
        {
            if (pid == 0 || pid == 4 || negative_cached(pid))
                return std::nullopt;

            sync_queries_.fetch_add(1, std::memory_order_relaxed);
            process_start_record record{ pid, 0, 0, {}, {} };
            parent_read parent;
            const DWORD error = query_process_error(pid, record.create_time, record.path, &parent);
            if (error != ERROR_SUCCESS || record.path.empty() || record.create_time == 0)
            {
                sync_failures_.fetch_add(1, std::memory_order_relaxed);
                // Remembered by PID only for failures that recur for the same process (access
                // denied, no usable path or time); after "no such process" the ID's next holder
                // must be queried at once.
                if (negative_cache_query_failure(error))
                    note_failed_query(pid);
                return std::nullopt;
            }
            record.name = std::wstring(file_name_of(record.path));
            // Read through the handle that gave the creation time and path. A failed read is recorded as
            // "start not seen" (parent_unreadable), not as a process without a parent, so a walk that
            // reaches it is not taken as a root. The process's start event, or the next snapshot, fills
            // the parent in. Until then the walk stops with start_unknown, which is not remembered while
            // the process runs (ancestry_is_memoizable()), so a late parent is seen by its next connection.
            record.parent_pid = parent.ok ? parent.pid : 0;
            record.parent_unreadable = !parent.ok;

            {
                std::unique_lock lock(tree_mutex_);
                tree_.record_start(record, process_tree::clock::now());
            }
            return record.create_time;
        }

        /// Drops memoized ancestries of owners that are no longer running: by the tree's view while
        /// the session runs, and by asking Windows once per PID after the session was lost.
        void prune_memo()
        {
            std::vector<memo_key> keys;
            {
                std::shared_lock lock(memo_mutex_);
                keys.reserve(memo_.size());
                for (const auto& [key, value] : memo_)
                    keys.push_back(key);
            }
            std::vector<memo_key> gone;
            if (running())
            {
                std::shared_lock lock(tree_mutex_);
                for (const auto& key : keys)
                {
                    if (!tree_.is_live(key.pid, key.create_time))
                        gone.push_back(key);
                }
            }
            else
            {
                std::unordered_map<std::uint32_t, std::pair<DWORD, std::uint64_t>> probed;
                for (const auto& key : keys)
                {
                    auto [it, inserted] = probed.try_emplace(key.pid, ERROR_SUCCESS, 0);
                    if (inserted)
                        it->second.first = query_create_time(key.pid, it->second.second);
                    const auto& [error, time] = it->second;
                    // Gone: no such process, or another one holds the ID. An error that does not
                    // say so (access denied) keeps the entry.
                    if ((error == ERROR_SUCCESS && time != key.create_time) || error == ERROR_INVALID_PARAMETER)
                        gone.push_back(key);
                }
            }
            if (gone.empty())
                return;
            std::unique_lock lock(memo_mutex_);
            for (const auto& key : gone)
                memo_.erase(key);
        }

        /// Logs the tree's statistics when a loss counter changed since the last report.
        void log_tree_stats()
        {
            process_tree::statistics t;
            {
                std::shared_lock lock(tree_mutex_);
                t = tree_.stats();
            }
            const auto& last = logged_stats_;
            const bool lost = t.dropped_starts != last.dropped_starts ||
                t.evicted_referenced_tombstones != last.evicted_referenced_tombstones;
            const bool changed = lost || t.evicted_tombstones != last.evicted_tombstones ||
                t.absent_exits != last.absent_exits || t.unknown_time_removed != last.unknown_time_removed;
            if (!changed)
                return;
            logged_stats_ = t;
            const auto carried = row_decisions_carried.load(std::memory_order_relaxed);
            if (lost)
            {
                NETLIB_LOG(log_level::warning,
                    "Process tree: the size limit of {} entries was reached ({}); some children may go direct; "
                    "{} routing decisions carried across table refreshes",
                    tree_.configured_limits().max_nodes, stats_text(t), carried);
            }
            else
            {
                NETLIB_LOG(log_level::info, "Process tree: {}; {} routing decisions carried across table refreshes",
                    stats_text(t), carried);
            }
        }

        void housekeeping_proc()
        {
            auto next_reconcile = std::chrono::steady_clock::now() + reconcile_interval;
            unsigned long lost_seen = 0;
            std::unique_lock lock(housekeeping_mutex_);
            while (!housekeeping_stop_)
            {
                if (housekeeping_cv_.wait_for(lock, housekeeping_interval, [this] { return housekeeping_stop_; }))
                    break;
                lock.unlock();
                try
                {
                    query_session_counters();
                    const unsigned long lost = events_lost_.load(std::memory_order_relaxed) +
                        realtime_buffers_lost_.load(std::memory_order_relaxed);
                    const auto now = std::chrono::steady_clock::now();
                    if (running() && (now >= next_reconcile || lost != lost_seen))
                    {
                        reconcile();
                        next_reconcile = now + reconcile_interval;
                    }
                    lost_seen = lost;
                    {
                        std::unique_lock tree_lock(tree_mutex_);
                        tree_.expire(process_tree::clock::now());
                    }
                    prune_memo();
                    log_tree_stats();
                }
                catch (...)
                {
                    // std::bad_alloc: the next round tries again.
                }
                lock.lock();
            }
        }

        void reset_counters() noexcept
        {
            starts_.store(0);
            stops_.store(0);
            parse_failures_.store(0);
            sync_queries_.store(0);
            sync_failures_.store(0);
            reconciles_.store(0);
            memoized_.store(0);
            events_lost_.store(0);
            realtime_buffers_lost_.store(0);
        }

        process_tree tree_;
        mutable std::shared_mutex tree_mutex_;

        std::vector<device_drive_mapping> devices_;
        std::chrono::steady_clock::time_point device_map_refreshed_{};
        std::shared_mutex device_map_mutex_;

        std::unordered_map<std::uint32_t, std::chrono::steady_clock::time_point> failed_queries_;
        std::mutex negative_mutex_;

        std::unordered_map<memo_key, std::shared_ptr<const process_ancestry>, memo_key_hash> memo_;
        mutable std::shared_mutex memo_mutex_;
        process_tree::statistics logged_stats_{}; ///< housekeeping thread only (and start())

        HANDLE instance_guard_{ nullptr };
        HANDLE guard_namespace_{ nullptr };
        bool guard_namespace_created_{ false };
        TRACEHANDLE session_handle_{ 0 };
        TRACEHANDLE consumer_handle_{ 0 };
        bool consumer_open_{ false };
        bool started_{ false };
        std::thread consumer_thread_;
        bool event_id_filter_{ true };

        std::thread housekeeping_thread_;
        std::mutex housekeeping_mutex_;
        std::condition_variable housekeeping_cv_;
        bool housekeeping_stop_{ false };

        std::atomic<bool> running_{ false };
        std::atomic<bool> stopping_{ false };
        std::atomic<std::uint64_t> starts_{ 0 };
        std::atomic<std::uint64_t> stops_{ 0 };
        std::atomic<std::uint64_t> parse_failures_{ 0 };
        std::atomic<std::uint64_t> sync_queries_{ 0 };
        std::atomic<std::uint64_t> sync_failures_{ 0 };
        std::atomic<std::uint64_t> reconciles_{ 0 };
        std::atomic<std::uint64_t> memoized_{ 0 };
        std::atomic<unsigned long> events_lost_{ 0 };
        std::atomic<unsigned long> realtime_buffers_lost_{ 0 };
    };
}
