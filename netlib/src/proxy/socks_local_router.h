#pragma once

#include "process_routing_policy.h"
#include "dns_routing_policy.h"
#include "../iphelper/process_tree_tracker.h"

namespace proxy
{
    /**
     * @class socks_local_router
     * @brief Implements a local router for handling SOCKS proxy traffic.
     *
     * The socks_local_router class manages TCP and UDP redirection, process-to-proxy mapping,
     * and dynamic network adapter filtering for transparent proxying. It integrates with
     * the system's network configuration and logging facilities, and provides mechanisms
     * for deferred process resolution, packet filtering, and proxy server management.
     *
     * Inherits from:
     * - iphelper::network_config_info<socks_local_router>: For network configuration monitoring and callbacks.
     * - netlib::log::logger<socks_local_router>: For logging router events and diagnostics.
     */
    class socks_local_router :  // NOLINT(clang-diagnostic-padded)
        public iphelper::network_config_info<socks_local_router>,
        public netlib::log::logger<socks_local_router>
    {
        // Type alias for the log level used by the logger base class.
        using log_level = netlib::log::log_level;

        /**
         * @brief Alias for the packet filter type from the ndisapi library.
         */
        using packet_filter = ndisapi::queued_multi_interface_packet_filter;

        // Allows the base class 'network_config_info' to access the private CRTP callback.
        friend network_config_info;

        /**
         * @brief Type alias for the SOCKS5 TCP proxy server specialized for IPv4.
         */
        using s5_tcp_proxy_server = tcp_proxy_server<socks5_tcp_proxy_socket<net::ip_address_v4>>;

        /**
         * @brief Type alias for the SOCKS5 UDP proxy server specialized for IPv4.
         */
        using s5_udp_proxy_server = socks5_local_udp_proxy_server<socks5_udp_proxy_socket<net::ip_address_v4>>;

        /**
         * @brief Type alias for the SOCKS5 TCP proxy server specialized for IPv6.
         */
        using s5_tcp_proxy_server_v6 = tcp_proxy_server<socks5_tcp_proxy_socket<net::ip_address_v6>>;

        /**
         * @brief Type alias for the SOCKS5 UDP proxy server specialized for IPv6.
         */
        using s5_udp_proxy_server_v6 = socks5_local_udp_proxy_server<socks5_udp_proxy_socket<net::ip_address_v6>>;

    public:
        enum supported_protocols : uint8_t
        {
            tcp,
            udp,
            both
        };

        enum supported_address_families : uint8_t
        {
            ipv4,
            ipv6,
            all
        };

        struct resolved_proxy_endpoint
        {
            std::optional<net::ip_endpoint<net::ip_address_v4>> ipv4;
            std::optional<net::ip_endpoint<net::ip_address_v6>> ipv6;
            std::string host;
        };

        /**
         * @brief Global DNS routing configuration (see set_dns_routing()).
         */
        struct dns_routing_settings
        {
            /// Direct (default) keeps UDP/TCP port 53 traffic off every proxy; Proxy sends it
            /// through proxy_id or drops it.
            dns_routing_mode mode{ dns_routing_mode::direct };

            /// Index returned by add_socks5_proxy() of the proxy that carries DNS in Proxy mode.
            /// std::nullopt in Proxy mode means no proxy is usable: every DNS packet is dropped.
            std::optional<size_t> proxy_id;

            /// Optional upstream DNS server used instead of the destination the application
            /// queried: an IPv4 or IPv6 literal with an optional port ("1.1.1.1",
            /// "1.1.1.1:53", "2606:4700:4700::1111", "[2606:4700:4700::1111]:53"). Empty keeps
            /// the original destination. Host names are rejected to avoid recursive resolution.
            std::string server_override;
        };

    private:
        static bool protocol_supports_tcp(const supported_protocols protocols) noexcept
        {
            return protocols == supported_protocols::both || protocols == supported_protocols::tcp;
        }

        static bool protocol_supports_udp(const supported_protocols protocols) noexcept
        {
            return protocols == supported_protocols::both || protocols == supported_protocols::udp;
        }

        static bool family_supports_ipv4(const supported_address_families families) noexcept
        {
            return families == supported_address_families::all || families == supported_address_families::ipv4;
        }

        static bool family_supports_ipv6(const supported_address_families families) noexcept
        {
            return families == supported_address_families::all || families == supported_address_families::ipv6;
        }

        /**
         * @brief Entry stored in the TCP source-port mappers: redirected destination
         *        endpoint and the steady-clock timestamp at which the mapping was
         *        created. The timestamp is used by process_resolve_thread_proc to evict
         *        stale entries whose SYN never produced a local proxy connection
         *        (e.g. RST/timeout). Templated on the address family so the IPv4 and
         *        IPv6 mappers share a single definition.
         */
        template <typename AddrT>
        struct tcp_mapper_entry_t  // NOLINT(clang-diagnostic-padded)
        {
            std::chrono::steady_clock::time_point created_at;
            net::ip_endpoint<AddrT> endpoint;
        };

        using tcp_mapper_entry = tcp_mapper_entry_t<net::ip_address_v4>;
        using tcp_mapper_entry_v6 = tcp_mapper_entry_t<net::ip_address_v6>;

        /**
         * @brief Stores a mapping of TCP source ports to their original destination
         *        endpoints, stamped with the time the entry was created so stale
         *        entries can be aged out. Separate maps are kept per address family
         *        because IPv4 and IPv6 connections may reuse the same source port
         *        value independently.
         */
        std::unordered_map<uint16_t, tcp_mapper_entry> tcp_mapper_;
        std::unordered_map<uint16_t, tcp_mapper_entry_v6> tcp_mapper_v6_;

        /**
         * @brief Maximum age for a tcp_mapper_ entry before it is considered stale and
         *        evicted by the resolve thread. SYN packets that never reach the local
         *        SOCKS5 server (e.g. RST'd, dropped, app gave up) would otherwise leak
         *        entries indefinitely.
         */
        static constexpr std::chrono::seconds tcp_mapper_entry_ttl_{ 30 };

        /**
         * @brief Maximum age for an uncommitted UDP source-port authorization.
         *
         * Unlike TCP, UDP setup may fail after the first redirected datagram while
         * establishing the SOCKS5 control connection and UDP ASSOCIATE. Keeping the
         * authorization until setup commits permits a retry; the TTL prevents stale
         * source-port reuse from authorizing an unrelated later socket.
         */
        static constexpr std::chrono::seconds udp_mapper_entry_ttl_{ 30 };

        /**
         * @brief Maximum number of packets that may be queued for deferred process
         *        resolution before new packets are dropped. Bounds memory growth of
         *        process_resolve_buffer_queue_ (and therefore the intermediate buffer
         *        pool) when the single-threaded resolver cannot keep up with the
         *        incoming packet rate.
         */
        static constexpr std::size_t max_resolve_queue_depth_ = 2048;

        /**
         * @brief Minimum interval between consecutive drop-counter warning logs from
         *        the resolver thread. The cumulative dropped count is preserved
         *        between emissions, so no information is lost — only the log rate
         *        is throttled to avoid flooding under sustained overload where
         *        resolver drain cycles can fire many times per second.
         */
        static constexpr std::chrono::seconds drop_log_throttle_interval_{ 5 };

        /// How often the Debug count of UDP DNS queries redirected to the DNS relay is checked.
        static constexpr std::chrono::seconds dns_redirect_log_interval_{ 30 };

        /**
         * @brief Cumulative count of TCP/UDP packets dropped because
         *        process_resolve_buffer_queue_ was full. Sampled and logged at a
         *        coarse rate from the resolver thread to avoid log floods under
         *        sustained overload.
         */
        std::atomic<std::uint64_t> resolve_queue_dropped_packets_{ 0 };

        /**
         * @brief Cumulative count of TCP/UDP packets dropped because the intermediate
         *        buffer pool failed to allocate. Reported alongside
         *        resolve_queue_dropped_packets_ via the same time-throttled log path
         *        in the resolver thread, avoiding a per-failure log line under
         *        memory pressure.
         */
        std::atomic<std::uint64_t> resolve_queue_alloc_failures_{ 0 };

        /**
         * @brief Stores the set of UDP ports being mapped.
         */
        std::unordered_map<uint16_t, std::chrono::steady_clock::time_point> udp_mapper_;
        std::unordered_map<uint16_t, std::chrono::steady_clock::time_point> udp_mapper_v6_;

        /**
         * @brief Mutex to synchronize access to the TCP port mapping.
         */
        std::mutex tcp_mapper_lock_;
        std::mutex tcp_mapper_v6_lock_;

        /**
         * @brief Mutex to synchronize access to the UDP port mapping.
         */
        std::mutex udp_mapper_lock_;
        std::mutex udp_mapper_v6_lock_;

        /**
         * @brief I/O completion port for asynchronous operations.
         */
        netlib::winsys::io_completion_port io_port_;

        /**
         * @brief Optional pcap stream logger for packet capture logging.
         */
        std::optional<pcap::pcap_stream_logger> pcap_logger_;

        /**
         * @brief Vector storing pairs of unique pointers to TCP and UDP proxy servers.
         */
        std::vector<std::pair<std::unique_ptr<s5_tcp_proxy_server>, std::unique_ptr<s5_udp_proxy_server>>> proxy_servers_;

        /**
         * @brief IPv6 counterpart of proxy_servers_. Kept index-aligned with
         *        proxy_servers_ (add_socks5_proxy() always appends to both), so a
         *        proxy index resolved from proxy_to_names_ selects the matching
         *        IPv4 and IPv6 proxy pair.
         */
        std::vector<std::pair<std::unique_ptr<s5_tcp_proxy_server_v6>, std::unique_ptr<s5_udp_proxy_server_v6>>> proxy_servers_v6_;

        /**
         * @brief Configured protocol support for each proxy, index-aligned with proxy_servers_.
         */
        std::vector<supported_protocols> proxy_protocols_;

        /**
         * @brief Configured destination address-family support for each proxy, index-aligned with proxy_servers_.
         */
        std::vector<supported_address_families> proxy_address_families_;

        /**
         * @brief Upstream SOCKS5 server endpoint of each proxy, index-aligned with proxy_servers_.
         *        Used by the DNS policy so ProxiFyre's own upstream traffic is never captured.
         */
        std::vector<net::ip_endpoint<net::ip_address_v4>> proxy_upstreams_;

        /**
         * @brief SOCKS5 credentials and upstream transport options of each proxy, index-aligned
         *        with proxy_servers_. Used to open the DNS relay's shared UDP association.
         */
        struct proxy_session_settings
        {
            std::optional<std::pair<std::string, std::string>> credentials;
            socks5_upstream_options upstream_options;
        };
        std::vector<proxy_session_settings> proxy_session_settings_;

        /**
         * @brief Global DNS routing state. Written only by set_dns_routing() while the router is
         *        inactive (under lifecycle_mutex_ and lock_); read by the packet handlers under
         *        lock_.
         */
        dns_routing_mode dns_mode_{ dns_routing_mode::direct };
        std::optional<size_t> dns_proxy_id_;
        std::optional<net::ip_endpoint<net::ip_address_v4>> dns_server_override_v4_;
        std::optional<net::ip_endpoint<net::ip_address_v6>> dns_server_override_v6_;

        /**
         * @brief Set once any SOCKS5 server has returned a UDP relay endpoint on port 53, before
         *        the relay socket sends anything. Only then can ProxiFyre's own UDP traffic that
         *        reaches the recursion guard be addressed to port 53 of a SOCKS5 server, so only
         *        then does the guard need a sender check for UDP (is_upstream_exemption_candidate()). Never
         *        cleared: relays already in use keep their port for the router's lifetime.
         */
        std::atomic_bool udp_relay_on_dns_port_{ false };

        /**
         * @brief The DNS proxy's UDP path: one SOCKS5 UDP association per address family shared
         *        by every UDP DNS query (socks5_dns_udp_relay.h). Created by start() in Proxy mode
         *        when the selected proxy carries UDP for that family, destroyed by stop(). Their
         *        listener ports are the DNS proxy's UDP listeners. Guarded by lock_.
         */
        std::unique_ptr<socks5_dns_udp_relay<net::ip_address_v4>> dns_udp_relay_v4_;
        std::unique_ptr<socks5_dns_udp_relay<net::ip_address_v6>> dns_udp_relay_v6_;

        /// Set from the moment the DNS relays start stopping until stop() no longer processes
        /// packets: new UDP DNS is blocked, but the relays' listener ports are still recognized
        /// so their last answers are translated. Cleared again by start_dns_udp_relays().
        /// Guarded by lock_.
        bool dns_udp_relays_stopping_{ false };

        /**
         * @brief Local source ports of UDP DNS queries redirected to the DNS relay, with the time
         *        of the last one. The relay accepts datagrams only from these ports (refreshed
         *        within udp_mapper_entry_ttl_). Swept by the resolver thread.
         */
        std::unordered_map<uint16_t, std::chrono::steady_clock::time_point> dns_udp_clients_v4_;
        std::unordered_map<uint16_t, std::chrono::steady_clock::time_point> dns_udp_clients_v6_;
        std::mutex dns_udp_clients_lock_;

        /**
         * @brief Count of DNS packets dropped by the Proxy-mode policy since the last
         *        throttled report from the resolver thread.
         */
        std::atomic<std::uint64_t> dns_blocked_packets_{ 0 };

        /**
         * @brief Count of packets sourced from a local proxy listener that could not be
         *        translated back and were dropped instead of being passed to the wire. Reported
         *        at a throttled rate by the resolver thread.
         */
        std::atomic<std::uint64_t> untranslated_listener_replies_{ 0 };

        /**
         * @brief Set once the first untranslatable listener reply of this run has been reported
         *        at warning level; later ones are only counted. Reset by start().
         */
        std::atomic_flag untranslated_listener_reply_logged_{};

        /**
         * @brief Count of listener segments dropped because their connection had just been
         *        aborted with RST. Expected during aborts, so reported at debug level only.
         */
        std::atomic<std::uint64_t> listener_segments_after_reset_{ 0 };

        /**
         * @brief Count of outbound ICMP errors about DNS answers dropped in Proxy mode since the
         *        last throttled report (see decide_icmp_error()).
         */
        std::atomic<std::uint64_t> dns_answer_icmp_errors_{ 0 };

        /**
         * @brief Cumulative counts of outbound UDP DNS queries rewritten for the DNS relay's local
         *        listener (handle_dns_udp()), per family. Compared with the DNS relay's own count of
         *        datagrams received on its listener, it shows whether queries were lost on the
         *        hand-off between the redirect and the relay. Debug only.
         */
        std::atomic<std::uint64_t> dns_udp_redirected_v4_{ 0 };
        std::atomic<std::uint64_t> dns_udp_redirected_v6_{ 0 };
        std::uint64_t dns_udp_redirected_reported_v4_{ 0 };
        std::uint64_t dns_udp_redirected_reported_v6_{ 0 };

        /**
         * @brief Set once the first dropped ICMP error about a DNS answer of this run has been
         *        reported at info level; later ones are only counted. Reset by start().
         */
        std::atomic_flag dns_answer_icmp_error_logged_{};

        /**
         * @brief Count of outbound ICMP errors about replies the per-port UDP proxy delivered,
         *        dropped since the last throttled report (see decide_icmp_error()).
         */
        std::atomic<std::uint64_t> proxied_udp_icmp_errors_{ 0 };

        /**
         * @brief Set once the first dropped ICMP error about a proxied UDP reply of this run has
         *        been reported at info level; later ones are only counted. Reset by start().
         */
        std::atomic_flag proxied_udp_icmp_error_logged_{};

        /**
         * @brief Whether the IPv4 and the IPv6 REDIRECT filter for outbound ICMP errors are in
         *        the driver table (install_icmp_error_filters(); cleared by
         *        remove_dns_filters()). Under lifecycle_mutex_.
         */
        std::array<bool, 2> icmp_error_filter_installed_{ false, false };

        /**
         * @brief One-shot flags so that each (family, transport, reason) block cause is
         *        described once in the log instead of once per packet.
         */
        std::array<std::atomic_flag, static_cast<size_t>(dns_block_reason::count) * 4> dns_block_reason_logged_{};

        /**
         * @brief Maps proxy indexes to their corresponding process names (sorted by proxy ID).
         */
        std::multimap<size_t, std::wstring> proxy_to_names_;

        /**
         * @brief A list of excluded process names.
         */
        std::vector<std::wstring> excluded_list_;

        /**
         * @brief includeChildren per proxy index (set_proxy_include_children()). Guarded by lock_.
         */
        std::vector<bool> proxy_include_children_;

        /**
         * @brief Incremented, under lock_, by every change of the rules, the exclusions, or the
         *        includeChildren flags. A routing decision cached on a connection under an older
         *        epoch is ignored (owner_match_rules::decision_epoch), so a runtime change applies
         *        to connections that were decided before it.
         */
        std::atomic<std::uint32_t> decision_epoch_{ 0 };

        /**
         * @brief Shared mutex to protect concurrent access to shared resources.
         */
        std::shared_mutex lock_;

        /**
         * @brief Serializes lifecycle operations (start(), stop(), and
         * add_socks5_proxy()) so that proxies cannot be created/started
         * concurrently with start()/stop() bookkeeping. Without this guard,
         * a proxy added via add_socks5_proxy() could slip into proxy_servers_
         * after a start() failure-cleanup snapshot is captured but before the
         * stop loop runs, leaving a started proxy that the cleanup misses.
         * This mutex is intentionally NOT held by the resolver thread or by
         * proxy cleanup threads, so it does not introduce new deadlock paths
         * with the existing lock_ ordering.
         */
        std::mutex lifecycle_mutex_;

        /**
         * @brief Unique pointer to the TCP redirect object.
         */
        std::unique_ptr<ndisapi::tcp_local_redirect<net::ip_address_v4>> tcp_redirect_{ nullptr };

        /**
         * @brief Unique pointer to the IPv6 TCP redirect object.
         */
        std::unique_ptr<ndisapi::tcp_local_redirect<net::ip_address_v6>> tcp_redirect_v6_{ nullptr };

        /**
         * @brief Unique pointer to the UDP redirect object.
         */
        std::unique_ptr<ndisapi::socks5_udp_local_redirect<net::ip_address_v4>> udp_redirect_{ nullptr };

        /**
         * @brief Unique pointer to the IPv6 UDP redirect object.
         */
        std::unique_ptr<ndisapi::socks5_udp_local_redirect<net::ip_address_v6>> udp_redirect_v6_{ nullptr };

        /**
         * @brief Unique pointer to the packet filter object.
         */
        std::unique_ptr<packet_filter> packet_filter_{ nullptr };

        /**
         * @brief Static filters for packet filtering.
         */
        ndisapi::static_filters static_filters_;

        /**
         * @brief Process lookup for IPv4 addresses.
         */
        iphelper::process_lookup<net::ip_address_v4> process_lookup_v4_;

        /**
         * @brief Process lookup for IPv6 addresses.
         */
        iphelper::process_lookup<net::ip_address_v6> process_lookup_v6_;

        /**
         * @brief Process-tree tracking for includeChildren rules. Started by start() only when an
         *        enabled rule uses includeChildren (start_process_tree_tracking()), stopped by
         *        stop(); otherwise it holds no session, thread, or snapshot.
         */
        iphelper::process_tree_tracker process_tree_tracker_;

        /**
         * @brief True while includeChildren rules are applied: set by start() when tracking
         *        started, cleared by stop(). Read by match_rules().
         */
        std::atomic<bool> inheritance_active_{ false };

        /**
         * @brief (ancestor image, child image) pairs already reported at Info level, so each
         *        inherited helper is named once per run. Bounded by inherited_log_limit.
         */
        std::set<std::pair<std::wstring, std::wstring>> inherited_logged_;
        std::mutex inherited_logged_lock_;
        static constexpr size_t inherited_log_limit = 1024;

        /**
         * @brief Mutex to protect the set of adapter names that need to be filtered.
         */
        std::shared_mutex adapters_to_filter_lock_;

        /**
         * @brief Set of adapter names that need to be filtered.
         */
        std::unordered_set<std::string> adapters_to_filter_;

        /**
         * @brief Thread for lazy process resolution.
         */
        std::thread process_resolve_thread_;

        /**
         * @brief Queue for holding pointers to intermediate_buffer objects that require process resolution.
         *
         * This queue is used to store buffers that need to be processed by the process resolution thread.
         * Access to this queue is synchronized using process_resolve_buffer_mutex_ and process_resolve_buffer_queue_cv_.
         */
        std::queue<netlib::ndisapi::intermediate_buffer_pool::intermediate_buffer_ptr> process_resolve_buffer_queue_;

        /**
         * @brief Mutex to guard access to the process_resolve_buffer_queue_.
         *
         * This mutex ensures thread-safe access to the buffer queue, preventing data races
         * when multiple threads are adding to or removing from the queue.
         */
        mutable std::mutex process_resolve_buffer_mutex_;

        /**
         * @brief Condition variable for synchronizing access to the process_resolve_buffer_queue_.
         *
         * This condition variable is used to notify waiting threads when new buffers are added to the queue,
         * allowing the process resolution thread to efficiently wait for work.
         */
        std::condition_variable process_resolve_buffer_queue_cv_;

        /**
         * @brief Shared pointer to an output stream for PCAP (packet capture) logging.
         *
         * This stream is used to write packet capture data when PCAP logging is enabled.
         * The stream is passed to the constructor and if valid, is used to initialize
         * the pcap_logger_ for packet logging functionality. The shared ownership allows
         * the stream to be safely shared across different components of the router.
         *
         * @see pcap_logger_
         * @see log_packet_to_pcap()
         */
        std::shared_ptr<std::ostream> pcap_log_stream_;

        /**
         * @brief When true, traffic whose owning process could not be resolved is never
         *        matched to a proxy and therefore remains direct.
         *
         * This is used by the explicitly requested limited/unelevated console mode. The
         * default is false so service and elevated operation retain the existing behavior,
         * including catch-all mappings for the synthetic unresolved process.
         */
        bool bypass_unresolved_processes_{ false };

        /**
        * @brief Atomic boolean to track the active status of the router.
        */
        std::atomic_bool is_active_{ false };

        /**
         * @brief Atomic flag that signals the deferred-resolve thread to exit.
         *
         * Set to true only after the packet filter has been fully stopped (so no
         * more enqueue_for_deferred_resolve calls can race the resolver thread's
         * exit decision). Kept distinct from is_active_ because stop() clears
         * is_active_ before stopping the packet filter, and the packet handler
         * thread can therefore still produce queued buffers while is_active_ is
         * already false. Gating the resolver's shutdown break on this flag (and
         * not on is_active_) ensures any buffers enqueued before stop_filter()
         * returns are still drained.
         */
        std::atomic_bool resolver_should_exit_{ false };

        /**
         * @brief Enqueues a TCP/UDP packet for deferred process resolution, dropping
         *        it if process_resolve_buffer_queue_ is already at capacity.
         *
         * Bounding the queue is what keeps the intermediate buffer pool's high-water
         * mark finite when the resolver thread cannot keep up with the incoming
         * packet rate. The capacity check is performed under
         * process_resolve_buffer_mutex_ before allocating from the pool so an
         * overload condition does not produce unnecessary buffer-pool churn.
         * The queued_multi_interface_packet_filter callback path drives this
         * function from a single packet processing thread, so the size check
         * and subsequent push are not racing other filter callbacks; the
         * implementation does not rely on exceeding max_resolve_queue_depth_
         * to remain bounded under concurrency.
         *
         * Defined in the private section above the constructor so its declaration
         * is in scope for the packet_filter callback lambda constructed in the
         * constructor body, regardless of compiler treatment of complete-class
         * context for member name lookup inside lambdas.
         *
         * @param buffer The intermediate buffer describing the packet to enqueue.
         * @return Always returns a 'drop' action: the packet is either queued for
         *         later re-injection (and therefore dropped from the current pass)
         *         or dropped outright due to overload / allocation failure.
         */
        packet_filter::packet_action enqueue_for_deferred_resolve(netlib::ndisapi::intermediate_buffer& buffer)
        {
            {
                std::scoped_lock lock(process_resolve_buffer_mutex_);
                if (process_resolve_buffer_queue_.size() >= max_resolve_queue_depth_)
                {
                    // The increment occurs while holding process_resolve_buffer_mutex_
                    // so this full-queue drop path is not expected to undercount due
                    // to contention. Treat the counter as a coarse overload signal
                    // rather than precise end-to-end accounting; if the
                    // single-callback-thread assumption changes in the future, the
                    // more likely concurrency artifact would be temporary queue
                    // overshoot from the unlocked allocation window below, not
                    // missed increments in this branch.
                    resolve_queue_dropped_packets_.fetch_add(1, std::memory_order_relaxed);
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
                }
            }

            if (auto allocated_buffer = netlib::ndisapi::intermediate_buffer_pool::instance().allocate(buffer))
            {
                bool pushed = false;
                {
                    std::scoped_lock lock(process_resolve_buffer_mutex_);
                    // Re-check capacity under the lock so the depth bound is
                    // enforced strictly even if multiple producers ever drive
                    // this path concurrently in the future. The allocation
                    // window above is unlocked, so without this re-check the
                    // queue could transiently exceed max_resolve_queue_depth_.
                    if (process_resolve_buffer_queue_.size() < max_resolve_queue_depth_)
                    {
                        process_resolve_buffer_queue_.push(std::move(allocated_buffer));
                        pushed = true;
                    }
                    else
                    {
                        resolve_queue_dropped_packets_.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                if (pushed)
                    process_resolve_buffer_queue_cv_.notify_one();
                // allocated_buffer falls out of scope here and is returned to the
                // pool automatically when not pushed.
            }
            else
            {
                // Treat allocation failure as a drop and account for it via a
                // dedicated counter so it is surfaced through the resolver
                // thread's time-throttled log path. Avoids emitting a log line
                // per failure under memory pressure, which could itself flood.
                resolve_queue_alloc_failures_.fetch_add(1, std::memory_order_relaxed);

                // Wake the resolver thread even when the queue remains empty
                // so allocation-failure diagnostics are not delayed until the
                // next timed maintenance wakeup. The drop-log path itself is
                // still throttled by drop_log_throttle_interval_, so a flood
                // of failures cannot translate into a flood of log lines.
                process_resolve_buffer_queue_cv_.notify_one();
            }
            return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
        }

        /**
         * @brief Compile-time selectors that return the TCP/UDP source-port mapper
         *        (and its lock) for the requested address family. They let the
         *        family-generic helpers (build_proxy_pair, process_*_packet_v6)
         *        reference the correct member without duplicating their bodies.
         */
        template <typename AddrT>
        auto& tcp_mapper_for() noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return tcp_mapper_;
            else
                return tcp_mapper_v6_;
        }

        template <typename AddrT>
        std::mutex& tcp_mapper_lock_for() noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return tcp_mapper_lock_;
            else
                return tcp_mapper_v6_lock_;
        }

        template <typename AddrT>
        auto& udp_mapper_for() noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return udp_mapper_;
            else
                return udp_mapper_v6_;
        }

        template <typename AddrT>
        std::mutex& udp_mapper_lock_for() noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return udp_mapper_lock_;
            else
                return udp_mapper_v6_lock_;
        }

        template <typename AddrT>
        auto& tcp_redirect_for() noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return *tcp_redirect_;
            else
                return *tcp_redirect_v6_;
        }

        template <typename AddrT>
        auto& udp_redirect_for() noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return *udp_redirect_;
            else
                return *udp_redirect_v6_;
        }

        template <typename AddrT>
        auto& dns_udp_clients_for() noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return dns_udp_clients_v4_;
            else
                return dns_udp_clients_v6_;
        }

        template <typename AddrT>
        const auto& dns_udp_relay_for() const noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return dns_udp_relay_v4_;
            else
                return dns_udp_relay_v6_;
        }

        template <typename AddrT>
        const std::optional<net::ip_endpoint<AddrT>>& dns_server_override_for() const noexcept
        {
            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                return dns_server_override_v4_;
            else
                return dns_server_override_v6_;
        }

    public:
        /**
         * The socks_local_router class constructor, used to set up a local router to handle SOCKS traffic.
         * It creates instances of `tcp_local_redirect`, `socks5_udp_local_redirect` and `queued_packet_filter`
         * for TCP and UDP redirection and packet filtering respectively.
         *
         * @param log_level A netlib::log::log_level object that defines the level of log information to be printed.
         *                  For instance, if log_level > netlib::log::log_level::debug, the router creates a pcap file for capturing network packets.
         * @param log_stream Optional reference to an output stream for logging.
         * @param pcap_log_stream Optional reference to an output stream for pcap logging.
         * @param bypass_unresolved_processes When true, traffic with an unresolved process
         *        owner is kept direct instead of being eligible for application matching.
         */
        explicit socks_local_router(const log_level log_level = log_level::error,
                                    std::shared_ptr<std::ostream> log_stream = nullptr,
                                    std::shared_ptr<std::ostream> pcap_log_stream = nullptr,
                                    const bool bypass_unresolved_processes = false) :
                                    logger(log_level, std::move(log_stream)),
                                    static_filters_{ true, true, log_level_, log_stream_ },
                                    process_lookup_v4_{ log_level_, log_stream_ },
                                    process_lookup_v6_{ log_level_, log_stream_ },
                                    process_tree_tracker_{ log_level_, log_stream_ },
                                    pcap_log_stream_(std::move(pcap_log_stream)),
                                    bypass_unresolved_processes_(bypass_unresolved_processes)
        {
            using namespace std::string_literals;

            // Test the MEMBER, not the constructor parameter: pcap_log_stream was moved-from into
            // pcap_log_stream_ on the initializer list above, so `if (pcap_log_stream)` was always
            // false and pcap logging was silently never enabled.
            if (pcap_log_stream_) {
                pcap_logger_.emplace(*pcap_log_stream_);
            }

            // Initialize TCP and UDP redirect objects
            tcp_redirect_ = std::make_unique<ndisapi::tcp_local_redirect<net::ip_address_v4>>(log_level_, log_stream);
            udp_redirect_ = std::make_unique<ndisapi::socks5_udp_local_redirect<net::ip_address_v4>>(
                log_level_, log_stream);

            // Initialize the IPv6 redirect objects. The lower redirect/proxy stack is
            // fully dual-stack (templated + if constexpr), so the IPv6 path mirrors the
            // IPv4 one: redirected IPv6 TCP/UDP egress is NAT'd to the local IPv6 proxy
            // listeners instead of leaking out unproxied.
            tcp_redirect_v6_ = std::make_unique<ndisapi::tcp_local_redirect<net::ip_address_v6>>(log_level_, log_stream);
            udp_redirect_v6_ = std::make_unique<ndisapi::socks5_udp_local_redirect<net::ip_address_v6>>(
                log_level_, log_stream);

            // Initialize packet filter
            packet_filter_ = std::make_unique<packet_filter>(
                nullptr,
                [this](HANDLE, netlib::ndisapi::intermediate_buffer& buffer)
                {
                    auto* const ethernet_header = reinterpret_cast<ether_header_ptr>(buffer.m_IBuffer);
                    const auto destination_mac = net::mac_address(ethernet_header->h_dest);
                    const auto ether_type = ntohs(ethernet_header->h_proto);

                    // IPv6 traffic from proxied apps would otherwise leave the machine
                    // unproxied; route it through the parallel IPv6 path.
                    if (ether_type == ETH_P_IPV6)
                    {
                        return handle_ipv6_filter(buffer, destination_mac);
                    }

                    if (ether_type != ETH_P_IP)
                    {
                        return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
                    }

                    log_packet_to_pcap(buffer);

                    const auto* const ip_header = reinterpret_cast<iphdr_ptr>(ethernet_header + 1);

                    if (ip_header->ip_p == IPPROTO_UDP)
                    {
                        // skip broadcast and multicast UDP packets
                        if (destination_mac.is_broadcast() || destination_mac.is_multicast())
                        {
                            return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
                        }

                        if (const auto result = process_udp_packet(buffer, false))
                        {
                            return result.value();
                        }
                        return enqueue_for_deferred_resolve(buffer);
                    }

                    if (ip_header->ip_p == IPPROTO_TCP)
                    {
                        if (const auto result = process_tcp_packet(buffer, false))
                        {
                            return result.value();
                        }
                        return enqueue_for_deferred_resolve(buffer);
                    }

                    if (ip_header->ip_p == IPPROTO_ICMP)
                    {
                        // Seen here only while install_icmp_error_filters() has installed the
                        // IPv4 filter (DNS Proxy mode, or an IPv4 UDP listener); otherwise the
                        // driver passes ICMP itself.
                        const auto ip_header_size = static_cast<std::size_t>(ip_header->ip_hl) * sizeof(DWORD);
                        const auto fragment = classify_ipv4_fragment(ntohs(ip_header->ip_off));
                        if (fragment != ipv4_fragment::later &&
                            buffer.m_Length > ETHER_HEADER_LENGTH + ip_header_size)
                        {
                            const auto* const icmp_message = reinterpret_cast<const uint8_t*>(ip_header) + ip_header_size;
                            return handle_outbound_icmp<net::ip_address_v4>(icmpv4_error_quote(icmp_message,
                                buffer.m_Length - ETHER_HEADER_LENGTH - ip_header_size));
                        }
                    }

                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
                });

            // Set up ICMP filter to pass all ICMP traffic
            ndisapi::filter<net::ip_address_v4> icmp_filter;
            icmp_filter
                .set_action(ndisapi::action_t::pass)
                .set_direction(ndisapi::direction_t::both)
                .set_protocol(IPPROTO_ICMP);

            // Add the ICMP filter to the static filters list
            static_filters_.add_filter_back(icmp_filter);
        }

        /**
         * Destructor for the socks_local_router class.
         * It ensures the router stops properly when an instance of the class is destroyed.
         */
        ~socks_local_router() override
        {
            try
            {
                if (is_active_.load(std::memory_order_acquire))
                {
                    NETLIB_DEBUG("Destructor calling stop()");
                    stop();
                }
            }
            catch (const std::exception& e)
            {
                // Log but don't throw from destructor
                // Throwing from destructor causes std::terminate/abort
                NETLIB_ERROR("Exception in ~socks_local_router::stop(): {}", e.what());
            }
            catch (...)
            {
                // Catch any other exceptions to prevent abort
                NETLIB_ERROR("Unknown exception in ~socks_local_router::stop()");
            }
        }

        /**
         * Copy constructor is deleted to prevent copying of the socks_local_router instance.
         */
        socks_local_router(const socks_local_router& other) = delete;

        /**
         * Move constructor is deleted to prevent moving of the socks_local_router instance.
         */
        socks_local_router(socks_local_router&& other) = delete;

        /**
         * Copy assignment operator is deleted to prevent copying of the socks_local_router instance.
         */
        socks_local_router& operator=(const socks_local_router& other) = delete;

        /**
         * Move assignment operator is deleted to prevent moving of the socks_local_router instance.
         */
        socks_local_router& operator=(socks_local_router&& other) = delete;

        /**
         * @brief Starts the proxies and the network filter if they are inactive.
         *
         * This function first checks whether the operation is inactive or not. If it is active, the function
         * returns false. If it is inactive, it sets the active flag to true, starts the thread pool associated
         * with the I/O completion port, and starts all the TCP and UDP proxies. Then, it updates the network
         * configuration and starts the network filter if the network configuration update was successful.
         * Finally, it sets up notifications for IP interface changes.
         *
         * @return false if the operation was already active at the start of this function, otherwise true
         *         (even if there were errors starting the operation).
         */
        /**
         * @brief Rolls back a partially- or fully-started router. Used by both the packet-filter
         *        start-failure path and start()'s exception handler. Safe on partial state: proxy
         *        stop() and stop_thread_pool() are idempotent and the resolver join is guarded by
         *        joinable(). Proxies are stopped OUTSIDE lock_ (proxy cleanup threads may contend
         *        for the same mutex, so holding lock_ across a stop() can deadlock).
         */
        void start_failure_cleanup()
        {
            if (!this->cancel_notify_ip_interface_change())
            {
                NETLIB_LOG(
                    log_level::error, "cancel_notify_ip_interface_change has failed, lasterror: {}",
                    GetLastError());
            }

            stop_dns_udp_relays();
            release_dns_udp_relays();

            std::vector<std::pair<s5_tcp_proxy_server*, s5_udp_proxy_server*>> proxies_to_stop;
            std::vector<std::pair<s5_tcp_proxy_server_v6*, s5_udp_proxy_server_v6*>> proxies_to_stop_v6;
            {
                std::shared_lock lock(lock_);
                proxies_to_stop.reserve(proxy_servers_.size());
                for (auto& [tcp, udp] : proxy_servers_)
                    proxies_to_stop.emplace_back(tcp.get(), udp.get());

                proxies_to_stop_v6.reserve(proxy_servers_v6_.size());
                for (auto& [tcp, udp] : proxy_servers_v6_)
                    proxies_to_stop_v6.emplace_back(tcp.get(), udp.get());
            }

            for (auto& [tcp, udp] : proxies_to_stop)
            {
                if (tcp) tcp->stop();
                if (udp) udp->stop();
            }

            for (auto& [tcp, udp] : proxies_to_stop_v6)
            {
                if (tcp) tcp->stop();
                if (udp) udp->stop();
            }

            io_port_.stop_thread_pool();

            stop_process_tree_tracking();

            is_active_.store(false);

            resolver_should_exit_.store(true);
            process_resolve_buffer_queue_cv_.notify_all();

            if (process_resolve_thread_.joinable())
                process_resolve_thread_.join();
        }

        bool start()
        {
            // Serialize lifecycle operations (start/stop/add_socks5_proxy) so
            // that a concurrent add_socks5_proxy() cannot register a started
            // proxy after the failure-cleanup snapshot has been captured.
            std::scoped_lock lifecycle_lock(lifecycle_mutex_);

            if (auto expected = false; !is_active_.compare_exchange_strong(expected, true))
            {
                NETLIB_LOG(log_level::error, "Filter is already active!");
                return false;
            }

            // Reset resolver-exit signal on every start so a previous
            // stop()/start() cycle does not leave the new resolver thread
            // pre-armed to exit. Also reset the drop/alloc-failure counters
            // so they reflect this run rather than leaking stale counts from
            // a prior stop()/start() cycle.
            resolver_should_exit_.store(false);
            resolve_queue_dropped_packets_.store(0, std::memory_order_relaxed);
            resolve_queue_alloc_failures_.store(0, std::memory_order_relaxed);

            // Exception safety: any throw after the is_active_ CAS above must not escape with
            // is_active_ still true (a half-started router that stop()/the destructor would then
            // mishandle). Wrap the whole bring-up; the catch at the end rolls back via
            // start_failure_cleanup(). Body indentation is left unchanged to keep the diff focused.
            try
            {

            if (!packet_filter_)
            {
                NETLIB_LOG(log_level::error, "Packet filter is not initialized!");
                // Roll back is_active_ so subsequent stop()/start() cycles see
                // a consistent inactive router state. The resolver thread has
                // not been started yet on this path, so resolver_should_exit_
                // does not need to be touched (it was just reset above).
                is_active_.store(false);
                return false;
            }

            if (!this->set_notify_ip_interface_change())
            {
                NETLIB_LOG(
                    log_level::error,
                    "set_notify_ip_interface_change has failed, lasterror: {}",
                    GetLastError());
            }

            // IPv6 listeners that started but whose pair partner failed are stopped AFTER
            // releasing lock_, mirroring stop()'s "never hold lock_ across a proxy stop()"
            // discipline (a proxy's teardown path may contend for shared state).
            std::vector<std::unique_ptr<s5_tcp_proxy_server_v6>> ipv6_disabled_tcp;
            std::vector<std::unique_ptr<s5_udp_proxy_server_v6>> ipv6_disabled_udp;

            {
                std::unique_lock lock(lock_);

                // Start thread pool
                io_port_.start_thread_pool();

                // Start proxies
                for (auto& [tcp, udp] : proxy_servers_)
                {
                    if (tcp)
                    {
                        if (!tcp->start())
                        {
                            NETLIB_LOG(log_level::error, "Failed to start TCP proxy on port: {}", tcp->proxy_port());
                        }
                    }

                    if (udp)
                    {
                        if (!udp->start())
                        {
                            NETLIB_LOG(log_level::error, "Failed to start UDP proxy on port: {}", udp->proxy_port());
                        }
                    }
                }

                // Start the IPv6 proxies (index-aligned with proxy_servers_). IPv6
                // listeners are optional: if the OS/socket stack rejects either half
                // of the pair, disable that IPv6 slot so later packet handling blocks
                // matched traffic instead of redirecting to a dead local port.
                for (auto& [tcp, udp] : proxy_servers_v6_)
                {
                    // Disable this IPv6 slot by moving its servers out of the shared
                    // vector (which nulls the slot) so they can be stopped and destroyed
                    // after lock_ is released rather than under it.
                    const auto disable_ipv6_pair = [&]
                    {
                        if (tcp)
                            ipv6_disabled_tcp.push_back(std::move(tcp));
                        if (udp)
                            ipv6_disabled_udp.push_back(std::move(udp));
                    };

                    if (tcp)
                    {
                        if (!tcp->start())
                        {
                            NETLIB_LOG(
                                log_level::warning,
                                "IPv6 TCP proxy on port {} is disabled because it failed to start.",
                                tcp->proxy_port());
                            disable_ipv6_pair();
                            continue;
                        }
                    }

                    if (udp)
                    {
                        if (!udp->start())
                        {
                            NETLIB_LOG(
                                log_level::warning,
                                "IPv6 UDP proxy on port {} is disabled because it failed to start.",
                                udp->proxy_port());
                            disable_ipv6_pair();
                        }
                    }
                }
            }

            // Stop any disabled IPv6 listeners without holding lock_.
            for (auto& tcp : ipv6_disabled_tcp)
                if (tcp)
                    tcp->stop();
            for (auto& udp : ipv6_disabled_udp)
                if (udp)
                    udp->stop();

            // stop() joined the redirects' cleanup threads; a later start() must run them again
            // so expired TCP and UDP entries (including closed and reset connections) are removed.
            if (tcp_redirect_)
                tcp_redirect_->restart();
            if (udp_redirect_)
                udp_redirect_->restart();
            if (tcp_redirect_v6_)
                tcp_redirect_v6_->restart();
            if (udp_redirect_v6_)
                udp_redirect_v6_->restart();

            {
                std::scoped_lock lock(dns_udp_clients_lock_);
                dns_udp_clients_v4_.clear();
                dns_udp_clients_v6_.clear();
            }
            start_dns_udp_relays();
            dns_blocked_packets_.store(0, std::memory_order_relaxed);
            untranslated_listener_replies_.store(0, std::memory_order_relaxed);
            untranslated_listener_reply_logged_.clear(std::memory_order_relaxed);
            listener_segments_after_reset_.store(0, std::memory_order_relaxed);
            dns_answer_icmp_errors_.store(0, std::memory_order_relaxed);
            dns_answer_icmp_error_logged_.clear(std::memory_order_relaxed);
            proxied_udp_icmp_errors_.store(0, std::memory_order_relaxed);
            proxied_udp_icmp_error_logged_.clear(std::memory_order_relaxed);
            for (auto& flag : dns_block_reason_logged_)
                flag.clear(std::memory_order_relaxed);

            // Proxy-mode DNS must take precedence over the LAN-bypass PASS filters: (re)install
            // the front-of-table REDIRECT filters with the current listener ports. If that fails,
            // fail start() instead of running with DNS able to bypass the policy.
            if (!install_dns_filters())
            {
                start_failure_cleanup();
                return false;
            }

            // Child-process inheritance: the ETW session runs only when a rule uses it. A failure
            // is logged and disables inheritance only; start() continues either way.
            start_process_tree_tracking();

            process_resolve_thread_ = std::thread(&socks_local_router::process_resolve_thread_proc, this);

            // Update network configuration and start filter
            update_network_configuration();
            if (!packet_filter_->start_filter())
            {
                NETLIB_LOG(log_level::error, "Failed to start NDIS packet filter");

                // Everything this start() brought up must be torn down (the packet filter never
                // started). Shared with the exception handler below.
                start_failure_cleanup();
            }
            }
            catch (const std::exception& e)
            {
                // Any throw after the is_active_ CAS (e.g. io_port_.start_thread_pool() ->
                // std::system_error on thread-create failure, update_network_configuration() ->
                // std::bad_alloc, or std::thread construction failing) would otherwise unwind with
                // is_active_ still true, leaving a half-started router that a later stop()/destructor
                // acts on incorrectly. Roll back to a clean inactive state, then report failure.
                NETLIB_LOG(log_level::error, "Exception while starting the router: {}; rolled back", e.what());
                start_failure_cleanup();
                return false;
            }
            catch (...)
            {
                NETLIB_LOG(log_level::error, "Unknown exception while starting the router; rolled back");
                start_failure_cleanup();
                return false;
            }

            return is_active_;
        }

        /**
         * @brief Stops the proxies and the network filter if they are active.
         *
         * This function first checks whether the operation is active or not. If it is inactive, the function
         * returns false. If it is active, it sets the active flag to false, cancels notifications for IP
         * interface changes, stops the network filter, and stops all the TCP and UDP proxies. Finally,
         * it stops the thread pool associated with the I/O completion port.
         *
         * @return false if the operation was not active at the start of this function, otherwise true
         *         (even if there were errors stopping the operation).
         */
        bool stop()
        {
            // Serialize lifecycle operations (start/stop/add_socks5_proxy) so
            // that an add_socks5_proxy() cannot interleave with the teardown
            // sequence below and leave a started proxy outside the stop loop.
            std::scoped_lock lifecycle_lock(lifecycle_mutex_);

            // A flag to indicate whether the operation was active or not.
            // If the value of is_active_ was already false, this function returns false
            if (auto expected = true; !is_active_.compare_exchange_strong(expected, false))
                return false;

            // Step 0: Stop the DNS relays while the packet filter still runs, so answers they
            // send while stopping are still translated (or dropped) instead of reaching the
            // network. They stay registered until no packet is processed any more (release
            // after Step 2), and new UDP DNS is blocked meanwhile.
            stop_dns_udp_relays();

            // Step 1: Stop the packet filter
            // This prevents new packets from being processed and queued
            NETLIB_DEBUG("Stopping packet filter");
            packet_filter_->stop_filter();

            // Step 2: Signal and join the process resolve thread
            // This ensures no more packets are being queued for processing.
            // resolver_should_exit_ is set only AFTER stop_filter() returns
            // so the resolver thread cannot observe an exit signal while the
            // packet handler thread is still potentially enqueuing buffers,
            // which would otherwise leave them stranded in
            // process_resolve_buffer_queue_.
            NETLIB_DEBUG("Stopping process resolve thread");
            resolver_should_exit_.store(true);
            process_resolve_buffer_queue_cv_.notify_all();

            if (process_resolve_thread_.joinable())
                process_resolve_thread_.join();

            // No packet is processed any more (deferred packets included), so the stopped DNS
            // relays can be released, and process-tree tracking can stop.
            release_dns_udp_relays();
            stop_process_tree_tracking();

            // Report the last DNS and listener drop counts, which the resolver thread may not
            // have reached.
            (void)report_listener_and_dns_drops();
            report_dns_udp_redirects(true);

            // Step 3: Stop all redirect objects FIRST to stop their cleanup threads
            // CRITICAL: Stop redirects before stopping proxies to ensure cleanup threads finish
            NETLIB_DEBUG("Stopping redirect objects");

            if (tcp_redirect_)
            {
                tcp_redirect_->stop();  // This should join the cleanup thread
            }

            if (udp_redirect_)
            {
                udp_redirect_->stop();  // This should join the cleanup thread
            }

            if (tcp_redirect_v6_)
            {
                tcp_redirect_v6_->stop();  // This should join the cleanup thread
            }

            if (udp_redirect_v6_)
            {
                udp_redirect_v6_->stop();  // This should join the cleanup thread
            }

            // Step 4: Stop all proxy servers WITHOUT holding lock_
            // CRITICAL: We must NOT hold lock_ while calling stop() or during destruction
            // because the cleanup threads inside the proxies need to acquire the same lock

            NETLIB_DEBUG("Stopping {} IPv4 proxy pairs", proxy_servers_.size());

            // Stop all IPv4 proxies without holding lock_
            for (size_t i = 0; i < proxy_servers_.size(); ++i)
            {
                if (proxy_servers_[i].first)
                {
                    NETLIB_DEBUG("Stopping IPv4 TCP proxy #{} on port {}", i, proxy_servers_[i].first->proxy_port());
                    proxy_servers_[i].first->stop();
                }

                if (proxy_servers_[i].second)
                {
                    NETLIB_DEBUG("Stopping IPv4 UDP proxy #{} on port {}", i, proxy_servers_[i].second->proxy_port());
                    proxy_servers_[i].second->stop();
                }
            }

            NETLIB_DEBUG("Stopping {} IPv6 proxy pairs", proxy_servers_v6_.size());

            // Stop all IPv6 proxies without holding lock_
            for (size_t i = 0; i < proxy_servers_v6_.size(); ++i)
            {
                if (proxy_servers_v6_[i].first)
                {
                    NETLIB_DEBUG("Stopping IPv6 TCP proxy #{} on port {}", i, proxy_servers_v6_[i].first->proxy_port());
                    proxy_servers_v6_[i].first->stop();
                }

                if (proxy_servers_v6_[i].second)
                {
                    NETLIB_DEBUG("Stopping IPv6 UDP proxy #{} on port {}", i, proxy_servers_v6_[i].second->proxy_port());
                    proxy_servers_v6_[i].second->stop();
                }
            }

            // Step 5: Stop the IOCP thread pool
            // At this point, all handlers registered by the proxy servers have been
            // unregistered by their respective stop() methods, so no new completions
            // will invoke callbacks that access destroyed objects.
            NETLIB_DEBUG("Stopping IOCP thread pool");
            io_port_.stop_thread_pool();

            // Step 6: Cancel IP interface change notifications
            // Attempt to cancel notification of IP interface changes
            if (!this->cancel_notify_ip_interface_change())
            {
                // Log an error if cancelling notification of IP interface changes failed
                NETLIB_ERROR("cancel_notify_ip_interface_change has failed, lasterror: {}",
                    GetLastError());
            }

            // Step 7: Wait for any in-flight callbacks to complete
            // The callback increments notify_ip_interface_ref_ on entry and decrements on exit.
            // We wait with timeout to prevent indefinite hangs if something goes wrong.
            NETLIB_DEBUG("Waiting for network interface callbacks to complete");

            using namespace std::chrono_literals;
            constexpr auto max_wait_duration = 5s;  // Maximum time to wait for callbacks
            constexpr auto initial_sleep = 1ms;
            constexpr auto max_sleep = 100ms;

            const auto start_time = std::chrono::steady_clock::now();
            auto current_sleep = initial_sleep;

            while (!this->notify_ip_interface_can_unload())
            {
                if (const auto elapsed = std::chrono::steady_clock::now() - start_time; elapsed >= max_wait_duration)
                {
                    NETLIB_WARNING("Timeout waiting for network interface callbacks to complete after {} seconds. "
                        "Proceeding with shutdown - potential resource leak or callback still in-flight.",
                        std::chrono::duration_cast<std::chrono::seconds>(elapsed).count());
                    break;
                }

                // Exponential backoff to reduce CPU usage while waiting
                std::this_thread::sleep_for(current_sleep);
                current_sleep = std::min(current_sleep * 2, max_sleep);
            }

            if (this->notify_ip_interface_can_unload())
            {
                NETLIB_DEBUG("All network interface callbacks completed");
            }

            NETLIB_INFO("socks_local_router stopped successfully");

            // Return the current active status (which should now be false)
            return !is_active_;
        }

        /**
         * @brief Enables LAN traffic bypass by adding pass-through filters.
         *
         * When called, traffic to/from local network ranges (10.x.x.x, 172.16.x.x-172.31.x.x,
         * 192.168.x.x, 224.0.0.x, 169.254.x.x) will pass through without being proxied.
         *
         * @note This must be called before start() to take effect.
         */
        void set_bypass_lan() noexcept
        {
            add_lan_passover_filters_v4();
            add_lan_passover_filters_v6();
            // In DNS Proxy mode, every start() (re)inserts port-53 REDIRECT filters ahead of these
            // PASS filters, so DNS addressed to LAN resolvers is still proxied.
        }

        /**
         * Checks whether the associated driver is loaded or not.
         * @return boolean representing the load status of the driver (true if loaded, false if not).
         */
        bool is_driver_loaded() const
        {
            return packet_filter_->IsDriverLoaded();
        }

    private:
        /**
         * @brief Builds a (TCP, UDP) SOCKS5 proxy-server pair for a single address
         *        family, without starting them.
         *
         * Both the IPv4 and IPv6 paths in add_socks5_proxy() go through this single
         * templated helper so the accept-callback logic (source-port mapper lookup,
         * TTL eviction, negotiate-context construction) lives in one place. The correct
         * per-family source-port mapper is selected at compile time via the
         * *_mapper_for<AddrT>() helpers.
         *
         * @tparam AddrT net::ip_address_v4 or net::ip_address_v6.
         * @param upstream The upstream SOCKS5 server endpoint the proxy connects to.
         *        For the IPv6 instantiation this is the IPv4-mapped form of the
         *        configured endpoint, so an IPv4 SOCKS5 server keeps working over the
         *        proxy's dual-stack upstream socket.
         * @param protocols Which of TCP/UDP to create.
         * @param cred_pair Optional SOCKS5 username/password.
         * @return Pair of unique_ptrs; either element is null when its protocol is not requested.
         */
        template <typename AddrT>
        std::pair<std::unique_ptr<tcp_proxy_server<socks5_tcp_proxy_socket<AddrT>>>,
                  std::unique_ptr<socks5_local_udp_proxy_server<socks5_udp_proxy_socket<AddrT>>>>
        build_proxy_pair(const net::ip_endpoint<AddrT>& upstream,
                         const supported_protocols protocols,
                         const std::optional<std::pair<std::string, std::string>>& cred_pair,
                         socks5_upstream_options upstream_options)
        {
            using tcp_server_t = tcp_proxy_server<socks5_tcp_proxy_socket<AddrT>>;
            using udp_server_t = socks5_local_udp_proxy_server<socks5_udp_proxy_socket<AddrT>>;
            using tcp_negotiate_t = tcp_server_t::negotiate_context_t;
            using udp_negotiate_t = udp_server_t::negotiate_context_t;

            auto tcp_server = (protocols == both || protocols == tcp)
                ? std::make_unique<tcp_server_t>(
                    0, io_port_,
                    [this, upstream, cred_pair, upstream_options](const AddrT address, const uint16_t port)  // NOLINT(clang-diagnostic-padded)
                        -> std::tuple<AddrT, uint16_t, std::unique_ptr<tcp_negotiate_t>>
                    {
                        auto& mapper = tcp_mapper_for<AddrT>();
                        std::scoped_lock lock(tcp_mapper_lock_for<AddrT>());

                        if (const auto it = mapper.find(port); it != mapper.end())
                        {
                            // Discard stale entries whose age has exceeded the TTL.
                            // Eviction is performed asynchronously by the resolver
                            // thread and may be delayed, so validate age at lookup
                            // time to avoid misrouting a new connection on a reused
                            // source port.
                            if (std::chrono::steady_clock::now() - it->second.created_at > tcp_mapper_entry_ttl_)
                            {
                                NETLIB_LOG(log_level::warning,
                                    "TCP Redirect entry for port {} was stale (age exceeded TTL); discarding.",
                                    port);
                                mapper.erase(it);
                                return std::make_tuple(AddrT{}, 0, nullptr);
                            }

                            NETLIB_LOG(log_level::debug,
                                "TCP Redirect entry was found for the {} : {} is {}",
                                std::string{ address }, port, it->second.endpoint.to_string());

                            auto remote_address = it->second.endpoint.ip;
                            auto remote_port = it->second.endpoint.port;

                            mapper.erase(it);

                            return std::make_tuple(upstream.ip, upstream.port,
                                std::make_unique<tcp_negotiate_t>(
                                    remote_address, remote_port,
                                    cred_pair ? std::optional(cred_pair.value().first) : std::nullopt,
                                    cred_pair ? std::optional(cred_pair.value().second) : std::nullopt,
                                    upstream_options));
                        }

                        return std::make_tuple(AddrT{}, 0, nullptr);
                    }, log_level_, log_stream_)
                : nullptr;

            auto udp_server = (protocols == both || protocols == udp)
                ? std::make_unique<udp_server_t>(
                    0, io_port_,
                    [this, upstream, cred_pair, upstream_options](const AddrT address, const uint16_t port)  // NOLINT(clang-diagnostic-padded)
                        -> std::tuple<AddrT, uint16_t, std::unique_ptr<udp_negotiate_t>>
                    {
                        auto& mapper = udp_mapper_for<AddrT>();
                        std::scoped_lock lock(udp_mapper_lock_for<AddrT>());

                        if (const auto it = mapper.find(port); it != mapper.end())
                        {
                            if (std::chrono::steady_clock::now() - it->second > udp_mapper_entry_ttl_)
                            {
                                NETLIB_LOG(log_level::warning,
                                    "UDP Redirect entry for port {} was stale (age exceeded TTL); discarding.",
                                    port);
                                mapper.erase(it);
                                return std::make_tuple(AddrT{}, 0, nullptr);
                            }

                            NETLIB_LOG(log_level::debug,
                                "UDP Redirect entry was found for the {} : {}",
                                std::string{ address }, port);

                            return std::make_tuple(upstream.ip, upstream.port,
                                std::make_unique<udp_negotiate_t>(
                                    AddrT{}, 0,
                                    cred_pair ? std::optional(cred_pair.value().first) : std::nullopt,
                                    cred_pair ? std::optional(cred_pair.value().second) : std::nullopt,
                                    upstream_options));
                        }

                        return std::make_tuple(AddrT{}, 0, nullptr);
                    }, log_level_, log_stream_,
                    [this]([[maybe_unused]] const AddrT address, const uint16_t port)
                    {
                        auto& mapper = udp_mapper_for<AddrT>();
                        std::scoped_lock lock(udp_mapper_lock_for<AddrT>());
                        mapper.erase(port);
                    },
                    [this](const net::ip_endpoint<AddrT>& relay)
                    {
                        note_udp_relay_endpoint(relay.port);
                    })
                : nullptr;

            return { std::move(tcp_server), std::move(udp_server) };
        }

    public:
        /**
         * Add a SOCKS5 proxy and optionally starts it.
         * @param endpoint string representing the endpoint of the SOCKS5 proxy server.
         * @param protocols enum representing the protocols to be proxied.
         * @param cred_pair optional pair of strings representing username and password for authentication.
         * @param address_families enum representing the destination address family/families to be proxied.
         * @param upstream_options transport and TLS settings for the upstream SOCKS5 connection.
         * @param start boolean flag to start the proxy server after creating it.
         * @return an optional value containing the index of the added proxy server if successful, std::nullopt otherwise.
         */
        std::optional<size_t> add_socks5_proxy(
            const std::string& endpoint,
            const supported_protocols protocols,
            const std::optional<std::pair<std::string, std::string>>& cred_pair,
            const supported_address_families address_families = supported_address_families::all,
            socks5_upstream_options upstream_options = {},
            const bool start = false
        )
        {
            using namespace std::string_literals;

            // Parse the endpoint to an IP address and port number. This may
            // perform a blocking DNS lookup via getaddrinfo, so it is
            // intentionally done OUTSIDE lifecycle_mutex_ so that a concurrent
            // start()/stop() cannot be stalled by name resolution.
            auto proxy_endpoint = parse_endpoint(endpoint);

            // If parsing failed, log the error and return nullopt
            if (!proxy_endpoint)
            {
                NETLIB_LOG(log_level::error, "Failed to parse the proxy endpoint {}", endpoint);
                return {};
            }

            const auto ipv4_destinations_enabled = family_supports_ipv4(address_families);
            const auto ipv6_destinations_enabled = family_supports_ipv6(address_families);

            if (!ipv4_destinations_enabled && !ipv6_destinations_enabled)
            {
                NETLIB_LOG(log_level::error,
                    "Failed to add SOCKS5 proxy {}: no destination address families are enabled.",
                    endpoint);
                return {};
            }

            if (upstream_options.is_tls() && upstream_options.tls.server_name.empty())
            {
                upstream_options.tls.server_name = proxy_endpoint->host;
            }

            if (!proxy_endpoint->ipv4)
            {
                NETLIB_LOG(log_level::error,
                    "Failed to add SOCKS5 proxy {}: the proxy endpoint must resolve to an IPv4 address.",
                    endpoint);
                return {};
            }

            // Serialize the lifecycle-state mutations (filter list, proxy
            // construction/start, and proxy_servers_ insertion) against
            // start()/stop() so that this function cannot register/start a
            // proxy concurrently with start() failure cleanup (which would
            // otherwise leave a running proxy that the cleanup snapshot of
            // proxy_servers_ has already missed) or with stop().
            std::scoped_lock lifecycle_lock(lifecycle_mutex_);

            // NOTE: the static PASS filters for the upstream endpoint are installed only AFTER
            // the proxy pair is successfully built and (optionally) started -- see below, just
            // before proxy_servers_ is updated. Installing them here (before build/start) leaked
            // orphaned driver filters on every failure path.

            try
            {
                // Create the IPv4 proxy-server pair first; this is the historical,
                // required path. The IPv6 pair is best-effort below so IPv4 proxy
                // registration still works on hosts where IPv6 sockets are disabled.
                std::unique_ptr<s5_tcp_proxy_server> socks_tcp_proxy_server;
                std::unique_ptr<s5_udp_proxy_server> socks_udp_proxy_server;
                proxy_session_settings session_settings{ cred_pair, upstream_options };

                if (ipv4_destinations_enabled)
                {
                    auto proxy_pair_v4 = build_proxy_pair<net::ip_address_v4>(
                        *proxy_endpoint->ipv4, protocols, cred_pair, upstream_options);
                    socks_tcp_proxy_server = std::move(proxy_pair_v4.first);
                    socks_udp_proxy_server = std::move(proxy_pair_v4.second);
                }

                std::unique_ptr<s5_tcp_proxy_server_v6> socks_tcp_proxy_server_v6;
                std::unique_ptr<s5_udp_proxy_server_v6> socks_udp_proxy_server_v6;
                std::optional<net::ip_endpoint<net::ip_address_v6>> upstream_v6;

                if (ipv6_destinations_enabled)
                {
                    try
                    {
                        // Use one deterministic upstream transport for both listener families.
                        // AF_INET6 listeners reach the proxy's A record through an IPv4-mapped
                        // address on their dual-stack sockets. This avoids silently selecting a
                        // potentially unroutable AAAA record merely because the destination is IPv6.
                        in6_addr mapped_upstream{};
                        mapped_upstream.u.Byte[10] = 0xff;
                        mapped_upstream.u.Byte[11] = 0xff;
                        const in_addr upstream_v4 = proxy_endpoint->ipv4->ip;
                        memcpy(&mapped_upstream.u.Byte[12], &upstream_v4, sizeof(upstream_v4));
                        upstream_v6 = net::ip_endpoint<net::ip_address_v6>{
                            net::ip_address_v6{ mapped_upstream },
                            proxy_endpoint->ipv4->port
                        };

                        auto proxy_pair_v6 = build_proxy_pair<net::ip_address_v6>(
                            *upstream_v6, protocols, cred_pair, upstream_options);
                        socks_tcp_proxy_server_v6 = std::move(proxy_pair_v6.first);
                        socks_udp_proxy_server_v6 = std::move(proxy_pair_v6.second);
                    }
                    catch (const std::exception& e)
                    {
                        NETLIB_LOG(log_level::warning,
                            "IPv6 SOCKS5 proxy listeners for {} are disabled: {}",
                            endpoint, e.what());
                    }
                    catch (...)
                    {
                        NETLIB_LOG(log_level::warning,
                            "IPv6 SOCKS5 proxy listeners for {} are disabled: unknown error",
                            endpoint);
                    }
                }

                const auto has_requested_listeners = [protocols](const auto& tcp_server, const auto& udp_server) noexcept
                {
                    return (!protocol_supports_tcp(protocols) || tcp_server) &&
                        (!protocol_supports_udp(protocols) || udp_server);
                };

                if (ipv4_destinations_enabled &&
                    !has_requested_listeners(socks_tcp_proxy_server, socks_udp_proxy_server))
                {
                    NETLIB_LOG(log_level::error,
                        "Failed to add SOCKS5 proxy {}: IPv4 destination listeners were not created.",
                        endpoint);
                    return {};
                }

                if (ipv6_destinations_enabled &&
                    !has_requested_listeners(socks_tcp_proxy_server_v6, socks_udp_proxy_server_v6))
                {
                    if (!ipv4_destinations_enabled)
                    {
                        NETLIB_LOG(log_level::error,
                            "Failed to add SOCKS5 proxy {}: IPv6 destination listeners were not created.",
                            endpoint);
                        return {};
                    }

                    NETLIB_LOG(log_level::warning,
                        "IPv6 destination proxying for {} is disabled because IPv6 listeners were not created.",
                        endpoint);
                    socks_tcp_proxy_server_v6.reset();
                    socks_udp_proxy_server_v6.reset();
                }

                if (start) // optionally start proxies
                {
                    // IPv4 listeners are required: on failure return nullopt and let
                    // the local unique_ptrs tear down (their destructors stop any listener
                    // that already started), so the add fails atomically.
                    const auto start_listener = [&endpoint, this](auto& server, const char* family,
                                                                  const char* proto) -> bool
                    {
                        if (!server)
                            return true;

                        if (!server->start())
                        {
                            NETLIB_LOG(log_level::error, "Failed to start {} {} SOCKS5 proxy {}", family, proto, endpoint);
                            return false;
                        }

                        NETLIB_LOG(log_level::info,
                            "Local {} {} proxy for {} is listening port: {}", family, proto, endpoint, server->proxy_port());
                        return true;
                    };

                    if (ipv4_destinations_enabled)
                    {
                        if (!start_listener(socks_tcp_proxy_server, "IPv4", "TCP")) return {};
                        if (!start_listener(socks_udp_proxy_server, "IPv4", "UDP")) return {};
                    }

                    const auto disable_ipv6_listeners = [&]
                    {
                        if (socks_tcp_proxy_server_v6)
                            socks_tcp_proxy_server_v6->stop();
                        if (socks_udp_proxy_server_v6)
                            socks_udp_proxy_server_v6->stop();

                        socks_tcp_proxy_server_v6.reset();
                        socks_udp_proxy_server_v6.reset();
                    };

                    if (ipv6_destinations_enabled &&
                        (!start_listener(socks_tcp_proxy_server_v6, "IPv6", "TCP") ||
                        !start_listener(socks_udp_proxy_server_v6, "IPv6", "UDP")))
                    {
                        if (!ipv4_destinations_enabled)
                            return {};

                        disable_ipv6_listeners();
                    }
                }

                // Reserve every index-aligned vector before touching the driver
                // filter table. Once these reserves succeed, publishing the proxy
                // pair below consists only of noexcept moves/copies.
                {
                    std::scoped_lock lock(lock_);
                    proxy_servers_.reserve(proxy_servers_.size() + 1);
                    proxy_servers_v6_.reserve(proxy_servers_v6_.size() + 1);
                    proxy_protocols_.reserve(proxy_protocols_.size() + 1);
                    proxy_address_families_.reserve(proxy_address_families_.size() + 1);
                    proxy_upstreams_.reserve(proxy_upstreams_.size() + 1);
                    proxy_session_settings_.reserve(proxy_session_settings_.size() + 1);
                }

                // Install PASS filters only for upstream addresses selected by
                // listeners that survived construction/start. Inbound filters match
                // the proxy as the packet source; outbound filters match it as the
                // destination.
                const auto install_upstream_filters = [this, protocols](const auto& upstream) -> bool  // NOLINT(clang-diagnostic-padded)
                {
                    using address_t = std::remove_cvref_t<decltype(upstream.ip)>;
                    const auto mask = []
                    {
                        if constexpr (std::is_same_v<address_t, net::ip_address_v4>)
                            return net::ip_address_v4{ "255.255.255.255" };
                        else
                            return net::ip_address_v6{ "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" };
                    }();
                    const net::ip_subnet<address_t> subnet{ upstream.ip, mask };

                    const auto create_filter = [&subnet, &upstream](const uint8_t protocol,
                                                                    const ndisapi::direction_t direction,
                                                                    const bool match_configured_port)
                    {
                        ndisapi::filter<address_t> filter;
                        filter.set_protocol(protocol)
                            .set_direction(direction)
                            .set_action(ndisapi::action_t::pass);

                        if (direction == ndisapi::direction_t::in)
                        {
                            filter.set_source_address(subnet);
                            if (match_configured_port)
                                filter.set_source_port(std::make_pair(upstream.port, upstream.port));
                        }
                        else
                        {
                            filter.set_dest_address(subnet);
                            if (match_configured_port)
                                filter.set_dest_port(std::make_pair(upstream.port, upstream.port));
                        }

                        return filter;  // NOLINT(clang-diagnostic-nrvo)
                    };

                    const auto first_filter_position = static_filters_.size();
                    const auto rollback = [this, first_filter_position]
                    {
                        while (static_filters_.size() > first_filter_position)
                        {
                            if (!static_filters_.remove_filter(static_cast<uint32_t>(first_filter_position)))
                            {
                                NETLIB_LOG(log_level::error,
                                    "Failed to roll back an upstream PASS filter at position {}.",
                                    first_filter_position);
                                break;
                            }
                        }
                    };

                    try
                    {
                        const auto add_filter = [this, &rollback](const auto& filter)
                        {
                            if (static_filters_.add_filter_back(filter))
                                return true;

                            rollback();
                            return false;
                        };

                        if (!add_filter(create_filter(IPPROTO_TCP, ndisapi::direction_t::out, true)) ||
                            !add_filter(create_filter(IPPROTO_TCP, ndisapi::direction_t::in, true)))
                            return false;

                        if (protocol_supports_udp(protocols))
                        {
                            // UDP ASSOCIATE may return a relay port unrelated to the
                            // configured SOCKS5 port. Exempt the proxy host's UDP traffic
                            // by address so relay packets cannot be captured recursively.
                            if (!add_filter(create_filter(IPPROTO_UDP, ndisapi::direction_t::out, false)) ||
                                !add_filter(create_filter(IPPROTO_UDP, ndisapi::direction_t::in, false)))
                                return false;
                        }

                        return true;
                    }
                    catch (...)
                    {
                        rollback();
                        throw;
                    }
                };

                const bool has_ipv4_listeners = socks_tcp_proxy_server || socks_udp_proxy_server;
                const bool has_ipv6_listeners = socks_tcp_proxy_server_v6 || socks_udp_proxy_server_v6;

                // A running router installed its ICMP error filters for the UDP listeners it had
                // at start(); one added now needs them as well (install_icmp_error_filters()).
                // Done before the upstream PASS filters: a failure here leaves nothing to roll
                // back, and a surplus ICMP filter only passes the messages through user mode.
                if ((socks_udp_proxy_server || socks_udp_proxy_server_v6) && is_active_.load(std::memory_order_acquire))
                {
                    dns_routing_mode mode;
                    {
                        std::shared_lock lock(lock_);
                        mode = dns_mode_;
                    }
                    if (!install_icmp_error_filters(mode, socks_udp_proxy_server != nullptr,
                            socks_udp_proxy_server_v6 != nullptr))
                    {
                        NETLIB_LOG(log_level::error,
                            "Failed to add SOCKS5 proxy {}: the outbound ICMP filters for its UDP listeners could "
                            "not be installed.", endpoint);
                        return {};
                    }
                }

                if ((has_ipv4_listeners || has_ipv6_listeners) && proxy_endpoint->ipv4)
                {
                    if (!install_upstream_filters(*proxy_endpoint->ipv4))
                    {
                        NETLIB_LOG(log_level::error,
                            "Failed to install upstream PASS filters for SOCKS5 proxy {}.", endpoint);
                        return {};
                    }
                }

                // Lock the mutex to safely add the proxy servers to the shared data
                // structures. proxy_servers_ and proxy_servers_v6_ are appended together
                // so they stay index-aligned (the returned index addresses both).
                std::scoped_lock lock(lock_);

                proxy_servers_.emplace_back(
                    std::move(socks_tcp_proxy_server), std::move(socks_udp_proxy_server));
                proxy_servers_v6_.emplace_back(
                    std::move(socks_tcp_proxy_server_v6), std::move(socks_udp_proxy_server_v6));
                proxy_protocols_.push_back(protocols);
                proxy_address_families_.push_back(address_families);
                proxy_upstreams_.push_back(*proxy_endpoint->ipv4);
                proxy_session_settings_.push_back(std::move(session_settings));

                return proxy_servers_.size() - 1; // Return the index of the added proxy server
            }
            catch (const std::exception& e)
            {
                NETLIB_LOG(log_level::error, "An exception was thrown while adding SOCKS5 proxy {} : {}",
                          endpoint, e.what());
            }

            return {}; // Return nullopt in case of error or exception
        }

        /**
         * Backwards-compatible overload with explicit destination address families.
         */
        std::optional<size_t> add_socks5_proxy(
            const std::string& endpoint,
            const supported_protocols protocols,
            const std::optional<std::pair<std::string, std::string>>& cred_pair,
            const supported_address_families address_families,
            const bool start
        )
        {
            return add_socks5_proxy(endpoint, protocols, cred_pair, address_families, {}, start);
        }

        /**
         * Backwards-compatible overload that enables both IPv4 and IPv6 destinations.
         */
        std::optional<size_t> add_socks5_proxy(
            const std::string& endpoint,
            const supported_protocols protocols,
            const std::optional<std::pair<std::string, std::string>>& cred_pair,
            const bool start
        )
        {
            return add_socks5_proxy(endpoint, protocols, cred_pair, supported_address_families::all, {}, start);
        }

        /**
         * Associates a process name to a specific proxy ID. This function is thread-safe.
         * @param process_name the name of the process to associate with a proxy
         * @param proxy_id the ID of the proxy server to associate with the process
         * @return True if the association was successful, False otherwise
         */
        bool associate_process_name_to_proxy(const std::wstring& process_name, const size_t proxy_id)
        {
            // The lock_guard object acquires the lock in a safe manner,
            // ensuring it gets released even if an exception is thrown.
            std::scoped_lock lock(lock_);

            try
            {
                // Associate the given process name to the specified proxy ID (rejected when the
                // proxy ID is not within the range of available proxies).
                if (!associate_process_name_pattern(proxy_to_names_, proxy_id, proxy_servers_.size(), process_name))
                {
                    NETLIB_LOG(log_level::error,
                        "associate_process_name_to_proxy: proxy index is out of range!");
                    return false; // Return false since the proxy_id is out of range
                }
                decision_epoch_.fetch_add(1, std::memory_order_acq_rel);
            }
            catch (const std::exception& e) {
                NETLIB_LOG(log_level::error, "Exception associating process name to proxy: {}", e.what());
                return false; // Return false if any exception occurs during the association
            }
            catch (...) {
                NETLIB_LOG(log_level::error, "Unknown exception associating process name to proxy.");
                return false;
            }

            return true; // Return true to indicate the association was successful
        }

        /**
         * @brief Sets whether the descendants of the processes that @p proxy_id's application
         *        names match are routed through that proxy too (the rule's "includeChildren").
         *
         * Must be called before start(): start() decides whether process-tree tracking runs, so
         * a change while the router runs could not start or stop it. Such a call is rejected
         * (logged) and changes nothing; stop() and start() again to apply new flags.
         * This function is thread-safe.
         * @return false when @p proxy_id is out of range or the router is running.
         */
        bool set_proxy_include_children(const size_t proxy_id, const bool include_children)
        {
            std::scoped_lock lock(lock_);

            // start() sets is_active_ before it reads the flags under lock_, so a call that sees it
            // clear is applied by that start().
            if (is_active_.load(std::memory_order_acquire))
            {
                NETLIB_LOG(log_level::error,
                    "set_proxy_include_children: includeChildren cannot be changed while the router runs; stop it first");
                return false;
            }

            if (proxy_id >= proxy_servers_.size())
            {
                NETLIB_LOG(log_level::error, "set_proxy_include_children: proxy index is out of range!");
                return false;
            }

            try
            {
                if (proxy_include_children_.size() <= proxy_id)
                    proxy_include_children_.resize(proxy_id + 1, false);
                proxy_include_children_[proxy_id] = include_children;
                decision_epoch_.fetch_add(1, std::memory_order_acq_rel);
            }
            catch (const std::exception& e)
            {
                NETLIB_LOG(log_level::error, "Exception setting includeChildren: {}", e.what());
                return false;
            }

            return true;
        }

        /**
         * @brief Adds a process name to the exclusion list. This function is thread-safe.
         * @param excluded_entry the name of the process to exclude
         * @return True if exclusion was successful, otherwise false
         */
        bool exclude_process_name(const std::wstring& excluded_entry) noexcept
        {
            // The lock_guard makes this function thread-safe against other operations using `lock_`.
            std::scoped_lock lock(lock_);

            try
            {
                // Append the excluded entry
                // Normalized like application patterns ('/' becomes '\\') and upper-cased.
                excluded_list_.push_back(to_upper(normalize_app_match_entry(excluded_entry)));
                decision_epoch_.fetch_add(1, std::memory_order_acq_rel);
            }
            catch (const std::exception& e) {
                NETLIB_LOG(log_level::error, "Exception excluding process name: {}", e.what());
                return false;
            }
            catch (...) {
                NETLIB_LOG(log_level::error, "Unknown exception excluding process name.");
                return false;
            }

            return true;
        }

        /**
         * @brief Configures the global DNS routing policy. Must be called before start().
         *
         * Direct mode lets UDP and TCP traffic to port 53 bypass every proxy, for both address
         * families and independently of application rules.
         *
         * Proxy mode sends all captured UDP and TCP traffic to port 53, whatever process sent
         * it (including the Windows DNS Client service), through the proxy @p settings.proxy_id
         * using the existing SOCKS5 UDP ASSOCIATE and TCP CONNECT paths. The policy fails
         * closed: when the selected proxy cannot carry a query (invalid reference, missing
         * transport, unsupported address family, listener unavailable, or SOCKS5 failure) the
         * query is dropped and never sent direct. Port-53 traffic takes precedence over LAN
         * bypass in this mode.
         *
         * An invalid configuration is rejected with a logged reason, and the router is left in
         * Proxy mode with no usable proxy so DNS is blocked rather than leaked.
         *
         * @return true when the configuration was applied as requested; false when it was
         *         rejected (Proxy mode then blocks DNS) or the router is already running.
         */
        bool set_dns_routing(const dns_routing_settings& settings)
        {
            std::scoped_lock lifecycle_lock(lifecycle_mutex_);

            if (is_active_.load(std::memory_order_acquire))
            {
                NETLIB_LOG(log_level::error, "DNS routing cannot be changed while the router is running.");
                return false;
            }

            std::scoped_lock lock(lock_);

            dns_mode_ = settings.mode;
            dns_proxy_id_.reset();
            dns_server_override_v4_.reset();
            dns_server_override_v6_.reset();

            if (settings.mode == dns_routing_mode::direct)
            {
                NETLIB_LOG(log_level::info, "DNS routing: Direct (UDP/TCP port 53 bypasses the SOCKS5 proxies).");
                return true;
            }

            // From here on dns_proxy_id_ stays empty (fail closed: all DNS is dropped) unless the
            // whole configuration is valid.
            const auto reject = [this](const std::string& reason)
            {
                NETLIB_LOG(log_level::error,
                    "DNS routing: Proxy mode configuration rejected: {} All DNS queries will be blocked "
                    "instead of being sent directly.", reason);
                return false;
            };

            if (!settings.proxy_id)
                return reject("no SOCKS5 proxy is available for DNS (the selected proxy was not created).");

            const auto proxy_id = *settings.proxy_id;
            if (proxy_id >= proxy_servers_.size() || proxy_id >= proxy_protocols_.size())
                return reject("proxy index " + std::to_string(proxy_id) + " does not refer to a configured proxy.");

            if (proxy_protocols_[proxy_id] != supported_protocols::both)
                return reject("the selected proxy must support both TCP and UDP (DNS uses UDP and falls back to TCP).");

            const auto families = proxy_id < proxy_address_families_.size()
                ? proxy_address_families_[proxy_id]
                : supported_address_families::all;

            if (!settings.server_override.empty())
            {
                const auto parsed = parse_dns_server_override(settings.server_override);
                if (!parsed)
                {
                    return reject("the DNS server override '" + settings.server_override +
                        "' is not an IPv4 or IPv6 literal with an optional port.");
                }

                if (std::holds_alternative<net::ip_endpoint<net::ip_address_v4>>(*parsed))
                {
                    if (!family_supports_ipv4(families))
                        return reject("the DNS server override is IPv4 but the selected proxy does not accept IPv4 destinations.");
                    dns_server_override_v4_ = std::get<net::ip_endpoint<net::ip_address_v4>>(*parsed);
                }
                else
                {
                    if (!family_supports_ipv6(families))
                        return reject("the DNS server override is IPv6 but the selected proxy does not accept IPv6 destinations.");
                    dns_server_override_v6_ = std::get<net::ip_endpoint<net::ip_address_v6>>(*parsed);
                }
            }

            dns_proxy_id_ = proxy_id;

            const auto upstream = proxy_id < proxy_upstreams_.size()
                ? proxy_upstreams_[proxy_id].to_string()
                : std::string{ "unknown" };
            const auto override_text = dns_server_override_v4_
                ? dns_server_override_v4_->to_string()
                : dns_server_override_v6_
                    ? "[" + dns_server_override_v6_->ip_to_string() + "]:" + dns_server_override_v6_->port_to_string()
                    : std::string{ "none (original destinations are kept)" };

            NETLIB_LOG(log_level::info,
                "DNS routing: Proxy via SOCKS5 proxy #{} ({}); server override: {}.",
                proxy_id, upstream, override_text);

            if (dns_server_override_v4_ || dns_server_override_v6_)
            {
                NETLIB_LOG(log_level::info,
                    "DNS routing: queries addressed to {} servers are blocked because the server override is {}.",
                    dns_server_override_v4_ ? "IPv6" : "IPv4", dns_server_override_v4_ ? "IPv4" : "IPv6");
            }

            return true;
        }

        /**
         * @brief Parses a DNS server override literal without resolving host names.
         * @return the IPv4 or IPv6 endpoint, or std::nullopt when @p value is not a literal.
         */
        static std::optional<std::variant<net::ip_endpoint<net::ip_address_v4>, net::ip_endpoint<net::ip_address_v6>>>
            parse_dns_server_override(const std::string& value)
        {
            const auto text = split_dns_server_override(value);
            if (!text)
                return std::nullopt;

            if (!text->bracketed && text->address.find(':') == std::string::npos)
            {
                in_addr address{};
                if (inet_pton(AF_INET, text->address.c_str(), &address) != 1)
                    return std::nullopt;
                const auto host_order = ntohl(address.S_un.S_addr);
                if (host_order == 0 || host_order == 0xffffffffu || (host_order & 0xf0000000u) == 0xe0000000u)
                    return std::nullopt;
                return net::ip_endpoint<net::ip_address_v4>{ net::ip_address_v4{ address }, text->port };
            }

            in6_addr address{};
            if (inet_pton(AF_INET6, text->address.c_str(), &address) != 1)
                return std::nullopt;
            if (IN6_IS_ADDR_UNSPECIFIED(&address) || IN6_IS_ADDR_MULTICAST(&address) || IN6_IS_ADDR_V4MAPPED(&address))
                return std::nullopt;
            return net::ip_endpoint<net::ip_address_v6>{ net::ip_address_v6{ address }, text->port };
        }

        /**
         * Resolves a proxy endpoint into the first usable address of each family.
         * Hostnames use AF_UNSPEC so an A record can be found even when DNS returns
         * AAAA first. Proxy registration currently requires that IPv4 result; the
         * IPv6 result is retained for diagnostics/future native-IPv6 upstream support.
         */
        static std::optional<resolved_proxy_endpoint> parse_endpoint(const std::string& endpoint)
        {
            std::string host;
            std::string service;

            if (endpoint.starts_with('['))
            {
                const auto closing_bracket = endpoint.find(']');
                if (closing_bracket == std::string::npos || closing_bracket == 1 ||
                    closing_bracket + 2 >= endpoint.size() || endpoint[closing_bracket + 1] != ':')
                {
                    return {};
                }

                host = endpoint.substr(1, closing_bracket - 1);
                service = endpoint.substr(closing_bracket + 2);
            }
            else
            {
                const auto separator = endpoint.rfind(':');
                if (separator == std::string::npos || separator == 0 || separator + 1 >= endpoint.size() ||
                    endpoint.find(':') != separator)
                {
                    return {};
                }

                host = endpoint.substr(0, separator);
                service = endpoint.substr(separator + 1);
            }

            uint16_t port = 0;
            const auto [parsed_to, parse_error] =
                std::from_chars(service.data(), service.data() + service.size(), port);
            if (parse_error != std::errc() || parsed_to != service.data() + service.size() || port == 0)
            {
                return {};
            }

            addrinfo hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;

            addrinfo* addresses = nullptr;
            if (getaddrinfo(host.c_str(), service.c_str(), &hints, &addresses) != 0)
            {
                return {};
            }

            resolved_proxy_endpoint result;
            result.host = host;
            for (const auto* address = addresses; address != nullptr; address = address->ai_next)
            {
                if (!result.ipv4 && address->ai_family == AF_INET &&
                    address->ai_addrlen >= static_cast<int>(sizeof(sockaddr_in)))
                {
                    const auto* const socket_address = reinterpret_cast<const sockaddr_in*>(address->ai_addr);
                    const net::ip_address_v4 ip{ socket_address->sin_addr };
                    if (ip != net::ip_address_v4{})
                    {
                        result.ipv4 = net::ip_endpoint<net::ip_address_v4>{ ip, port };
                    }
                }
                else if (!result.ipv6 && address->ai_family == AF_INET6 &&
                    address->ai_addrlen >= static_cast<int>(sizeof(sockaddr_in6)))
                {
                    const auto* const socket_address = reinterpret_cast<const sockaddr_in6*>(address->ai_addr);
                    const net::ip_address_v6 ip{ socket_address->sin6_addr };
                    if (ip != net::ip_address_v6{})
                    {
                        result.ipv6 = net::ip_endpoint<net::ip_address_v6>{ ip, port };
                    }
                }

                if (result.ipv4 && result.ipv6)
                {
                    break;
                }
            }

            freeaddrinfo(addresses);
            if (!result.ipv4 && !result.ipv6)
            {
                return {};
            }

            return result;
        }

    private:
        /// <summary>
        /// Converts std::wstring to upper case
        /// </summary>
        /// <param name="str">wide char string to convert</param>
        /// <returns>resulted wide char string</returns>
        static std::wstring to_upper(const std::wstring& str)
        {
            // Same invariant Unicode uppercase as owner_identity, so configured
            // entries and resolved owners are folded identically.
            return iphelper::network_process::to_upper(str);
        }

        /**
         * @brief The router's matching configuration for the owner routing helpers in
         *        process_routing_policy.h. The caller holds lock_.
         */
        owner_match_rules match_rules() const noexcept
        {
            return { proxy_to_names_, excluded_list_, bypass_unresolved_processes_, ::GetCurrentProcessId(),
                // Not process_tree_tracker_.running(): after an unexpected session loss the tracker
                // still answers from what it learned, so decisions do not flip and the catch-all
                // keeps its place after the inheriting rules.
                inheritance_active_.load(std::memory_order_acquire) ? &proxy_include_children_ : nullptr,
                decision_epoch_.load(std::memory_order_acquire) };
        }

        /**
         * @brief The decision epoch while child-process inheritance is active, else none (see
         *        route_owner()). Reads two atomics; takes no lock.
         */
        std::optional<std::uint32_t> inheritance_epoch() const noexcept
        {
            if (!inheritance_active_.load(std::memory_order_acquire))
                return std::nullopt;
            return decision_epoch_.load(std::memory_order_acquire);
        }

        /**
         * @brief What proxy @p proxy_id offers to @p Transport traffic of @p Family. The caller
         *        holds lock_. proxy_servers_v6_ is kept index-aligned with proxy_servers_, so the
         *        same proxy_to_names_ mapping selects the matching IPv6 proxy.
         */
        template <owner_transport Transport, owner_family Family>
        proxy_route_target route_target(const size_t proxy_id) const
        {
            proxy_route_target target;

            target.transport_supported = proxy_id < proxy_protocols_.size() &&
                (Transport == owner_transport::tcp
                    ? protocol_supports_tcp(proxy_protocols_[proxy_id])
                    : protocol_supports_udp(proxy_protocols_[proxy_id]));

            target.family_supported = proxy_id >= proxy_address_families_.size() ||
                (Family == owner_family::ipv4
                    ? family_supports_ipv4(proxy_address_families_[proxy_id])
                    : family_supports_ipv6(proxy_address_families_[proxy_id]));

            const auto listener_port = [proxy_id](const auto& servers) -> std::optional<uint16_t>
            {
                if (proxy_id >= servers.size())
                    return std::nullopt;

                if constexpr (Transport == owner_transport::tcp)
                {
                    if (servers[proxy_id].first)
                        return servers[proxy_id].first->proxy_port();
                }
                else
                {
                    if (servers[proxy_id].second)
                        return servers[proxy_id].second->proxy_port();
                }

                return std::nullopt;
            };

            if constexpr (Family == owner_family::ipv4)
                target.listener_port = listener_port(proxy_servers_);
            else
                target.listener_port = listener_port(proxy_servers_v6_);

            return target;
        }

        /**
         * @brief Selects the proxy for @p process's @p Transport traffic of @p Family.
         *
         * The first configured application pattern that matches the process decides (see
         * match_owner_to_app() for the matching and exclusion semantics); see
         * select_proxy_port() for the outcomes.
         */
        template <owner_transport Transport, owner_family Family>
        proxy_port_result get_proxy_port(const std::shared_ptr<iphelper::network_process>& process)
        {
            if (!process) return {};

            std::shared_lock lock(lock_);

            const auto rules = match_rules();
            const auto target_of = [this](const size_t proxy_id) { return route_target<Transport, Family>(proxy_id); };

            if (rules.include_children == nullptr)
                return select_proxy_port(rules, *process, target_of);

            try
            {
                return select_proxy_port(rules, *process, target_of,
                    [this](const iphelper::network_process& owner, std::vector<inheritance_ancestor>& ancestors)
                    {
                        // Memoized per (PID, creation time): no tree walk for a known process. The
                        // row's creation time keeps a later holder of a reused ID from owning it.
                        const auto ancestry = process_tree_tracker_.owner_ancestry(owner.id, owner.created);
                        ancestors.reserve(ancestry->ancestors.size());
                        for (const auto& ancestor : ancestry->ancestors)
                            ancestors.push_back({ ancestor.pid, ancestor.name, ancestor.path });
                    },
                    [this, &process](const rule_match& match, const inheritance_ancestor& ancestor)
                    {
                        log_inherited_match(*process, match, ancestor);
                    },
                    [this, &process](const rule_match&, const inheritance_ancestor& ancestor)
                    {
                        NETLIB_LOG(log_level::debug,
                            "{} (PID {}): inheritance stops at the excluded ancestor {} (PID {}); decided as a "
                            "process with no inheriting ancestor (catch-all, if any)",
                            tools::strings::to_string(process->name), process->id,
                            tools::strings::to_string(ancestor.name), ancestor.pid);
                    });
            }
            catch (const std::exception& e)
            {
                // std::bad_alloc while walking the ancestry: decide without ancestors. A rule that
                // matches the process itself still wins over the catch-all, which stays last.
                NETLIB_LOG(log_level::warning, "Child-process inheritance skipped for PID {}: {}", process->id, e.what());
                return select_proxy_port_without_ancestors(rules, *process, target_of);
            }
        }

        /**
         * @brief Logs that an owner was routed by an ancestor's includeChildren rule: at Debug
         *        level every time, at Info level once per (ancestor image, owner image) pair.
         */
        void log_inherited_match(const iphelper::network_process& owner, const rule_match& match,
            const inheritance_ancestor& ancestor)
        {
            const auto entry = match.entry ? tools::strings::to_string(*match.entry) : std::string{};
            bool first = false;
            if (get_log_level() >= log_level::info)
            {
                std::scoped_lock lock(inherited_logged_lock_);
                if (inherited_logged_.size() < inherited_log_limit)
                    first = inherited_logged_.emplace(ancestor.name, owner.name).second;
            }

            if (first)
            {
                NETLIB_LOG(log_level::info,
                    "{} (PID {}) is routed through proxy #{} as a descendant of {} (PID {}), which matches the "
                    "includeChildren entry \"{}\"; further descendants with this name are logged at Debug level",
                    tools::strings::to_string(owner.name), owner.id, match.proxy_id,
                    tools::strings::to_string(ancestor.name), ancestor.pid, entry);
            }
            else
            {
                NETLIB_LOG(log_level::debug,
                    "{} (PID {}) inherits proxy #{} from ancestor {} (PID {}, entry \"{}\", depth {})",
                    tools::strings::to_string(owner.name), owner.id, match.proxy_id,
                    tools::strings::to_string(ancestor.name), ancestor.pid, entry, match.ancestor_index + 1);
            }
        }

        /**
         * @brief Starts process-tree tracking when an enabled rule uses includeChildren. Called by
         *        start() under lifecycle_mutex_, without lock_.
         */
        void start_process_tree_tracking()
        {
            bool needed;
            {
                // A new run decides afresh: decisions cached by an earlier run are ignored.
                std::unique_lock lock(lock_);
                decision_epoch_.fetch_add(1, std::memory_order_acq_rel);
                needed = any_rule_includes_children(proxy_to_names_, proxy_include_children_);
            }

            inheritance_active_.store(false, std::memory_order_release);
            iphelper::reset_row_decision_carry();
            if (!needed)
                return;

            {
                std::scoped_lock lock(inherited_logged_lock_);
                inherited_logged_.clear();
            }

            // A tracking failure, including an exception (std::bad_alloc in the seed, a thread that
            // cannot be created), turns off includeChildren for this run only: the router starts
            // and every rule keeps matching processes directly, as in 2.9.0.
            bool started = false;
            try
            {
                started = process_tree_tracker_.start();
            }
            catch (const std::exception& e)
            {
                NETLIB_LOG(log_level::error, "Process tree tracking failed to start: {}", e.what());
                stop_tracker_after_failure();
            }
            catch (...)
            {
                NETLIB_LOG(log_level::error, "Process tree tracking failed to start: unknown exception");
                stop_tracker_after_failure();
            }

            if (!started)
            {
                NETLIB_LOG(log_level::error,
                    "includeChildren is disabled for this run because process tracking could not start (see the "
                    "message above): child processes are not routed through their parent's proxy, and the catch-all "
                    "keeps its position in the rule order. Every other rule works as configured.");
            }
            inheritance_active_.store(started, std::memory_order_release);
        }

        /// Tears down whatever a failed process_tree_tracker::start() brought up. Never throws.
        void stop_tracker_after_failure() noexcept
        {
            try
            {
                process_tree_tracker_.stop();
            }
            catch (...)
            {
                // Nothing more can be done; tracking stays off.
            }
        }

        /// Stops process-tree tracking (idempotent). Called without lock_.
        void stop_process_tree_tracking()
        {
            inheritance_active_.store(false, std::memory_order_release);
            process_tree_tracker_.stop();
            // Further captures are the 2.9.0 O(1) swap; the stop summary already reported the count.
            iphelper::reset_row_decision_carry();
        }

        /**
         * Checks if the given TCP port number is being used by any of the current proxy servers.
         * @param port The TCP port number to check.
         * @return True if the port number is used by any proxy server, false otherwise.
         */
        bool is_tcp_proxy_port(const uint16_t port)
        {
            // Locks the proxy servers list for reading.
            std::shared_lock lock(lock_);

            // Checks each proxy server to see if the given port number is being used.
            // Returns true if any server is using the port, false otherwise.
            return std::ranges::any_of(std::as_const(proxy_servers_), [port](auto& proxy)
            {
                if (proxy.first && proxy.first->proxy_port() == port)
                    return true;
                return false;
            });
        }

        /**
         * Checks if the given UDP port number is being used by any of the current proxy servers.
         * @param port The UDP port number to check.
         * @return True if the port number is used by any proxy server, false otherwise.
         */
        bool is_udp_proxy_port(const uint16_t port)
        {
            // Locks the proxy servers list for reading.
            std::shared_lock lock(lock_);

            // Checks each proxy server, and the DNS relay, to see if the given port number is
            // being used. Returns true if any of them is using the port, false otherwise.
            if (dns_udp_relay_v4_ && dns_udp_relay_v4_->listener_port() == port)
                return true;

            return std::ranges::any_of(std::as_const(proxy_servers_), [port](auto& proxy)
            {
                if (proxy.second && proxy.second->proxy_port() == port)
                    return true;
                return false;
            });
        }


        /**
         * IPv6 counterpart of is_tcp_proxy_port(): checks the IPv6 TCP proxy listeners.
         */
        bool is_tcp_proxy_port_v6(const uint16_t port)
        {
            std::shared_lock lock(lock_);

            return std::ranges::any_of(std::as_const(proxy_servers_v6_), [port](auto& proxy)
            {
                if (proxy.first && proxy.first->proxy_port() == port)
                    return true;
                return false;
            });
        }

        /**
         * IPv6 counterpart of is_udp_proxy_port(): checks the IPv6 UDP proxy listeners and the
         * IPv6 DNS relay.
         */
        bool is_udp_proxy_port_v6(const uint16_t port)
        {
            std::shared_lock lock(lock_);

            if (dns_udp_relay_v6_ && dns_udp_relay_v6_->listener_port() == port)
                return true;

            return std::ranges::any_of(std::as_const(proxy_servers_v6_), [port](auto& proxy)
            {
                if (proxy.second && proxy.second->proxy_port() == port)
                    return true;
                return false;
            });
        }

        // ---------------------------------------------------------------------------------
        // Global DNS policy (see set_dns_routing() and dns_routing_policy.h)
        // ---------------------------------------------------------------------------------

        /**
         * @brief Local listener port of the DNS proxy for @p Transport and family @p AddrT.
         *        The caller holds lock_.
         */
        template <typename AddrT, dns_transport Transport>
        std::optional<uint16_t> dns_listener_port_locked() const
        {
            if (!dns_proxy_id_)
                return std::nullopt;

            if constexpr (Transport == dns_transport::udp)
            {
                // UDP DNS goes through the DNS relay's shared association, not the proxy's
                // per-source-port UDP listener.
                const auto& relay = dns_udp_relay_for<AddrT>();
                return relay && !dns_udp_relays_stopping_
                    ? std::optional<uint16_t>{ relay->listener_port() }
                    : std::nullopt;
            }
            else
            {
                const auto listener = [id = *dns_proxy_id_](const auto& servers) -> std::optional<uint16_t>
                {
                    if (id >= servers.size() || !servers[id].first)
                        return std::nullopt;
                    return servers[id].first->proxy_port();
                };

                if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                    return listener(proxy_servers_);
                else
                    return listener(proxy_servers_v6_);
            }
        }

        /**
         * @brief True when @p destination (and, for TCP, @p port) is one of ProxiFyre's own
         *        SOCKS5 upstream servers. This is only the cheap pre-filter of the recursion guard
         *        (decide_dns_upstream_guard()): a matching port-53 packet is exempt from the DNS
         *        policy only when its sender is ProxiFyre itself, so a SOCKS5 server listening on
         *        port 53 cannot cause a redirect loop while other processes' queries to a host that
         *        is also a resolver are still proxied. UDP is matched by address only because a UDP
         *        ASSOCIATE relay port is unrelated to the configured port. The caller holds lock_.
         */
        template <typename AddrT, dns_transport Transport>
        bool is_upstream_destination_locked(const AddrT& destination, const uint16_t port) const
        {
            return std::ranges::any_of(proxy_upstreams_, [&](const net::ip_endpoint<net::ip_address_v4>& upstream)
            {
                if (Transport == dns_transport::tcp && upstream.port != port)
                    return false;

                if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                {
                    return destination == upstream.ip;
                }
                else
                {
                    // SOCKS5 servers are IPv4 (add_socks5_proxy()). IPv6 sockets reach them through
                    // IPv4-mapped addresses, which leave the host as IPv4 packets, so no IPv6 packet
                    // is addressed to one.
                    return false;
                }
            });
        }

        /// Routing decision plus the effective upstream destination of a DNS packet.
        template <typename AddrT>
        struct dns_route
        {
            dns_route_decision decision;
            std::optional<net::ip_endpoint<AddrT>> server_override; ///< set when the destination is rewritten
        };

        /**
         * @brief Accounts for a packet from a local proxy listener that could not be translated
         *        back and was dropped. The first one per run is reported at warning level; the
         *        running count is reported by the resolver thread at a throttled rate.
         */
        void note_untranslated_listener_reply()
        {
            untranslated_listener_replies_.fetch_add(1, std::memory_order_relaxed);
            if (!untranslated_listener_reply_logged_.test_and_set(std::memory_order_relaxed))
            {
                NETLIB_LOG(log_level::warning,
                    "A packet from a local proxy listener could not be translated back to its client and was dropped "
                    "rather than sent to the network (for example a fragmented or malformed reply, or one for a "
                    "connection that is no longer tracked). Further occurrences are counted.");
            }
        }

        /**
         * @brief Applies decide_icmp_error() to an outbound ICMP or ICMPv6 message.
         *
         * A reply delivered by a local listener is presented as coming from the remote endpoint:
         * a DNS answer in Proxy mode, or a datagram on a UDP flow the per-port UDP proxy
         * redirected. If the client's socket has closed, the stack reports the reply to that
         * endpoint with an ICMP error that quotes it; passing the error would send the reply to
         * it in clear, from the computer's own address, so it is dropped. The DNS mode lock is
         * taken only for a message that quotes a packet from port 53, and the redirect's lock
         * only for one that quotes a UDP datagram.
         *
         * @tparam AddrT Address type of the message's family; selects the UDP redirect.
         * @param quote The transport ports of the packet the message quotes, if it is an error
         *        about a UDP datagram or TCP segment.
         */
        template <typename AddrT>
        packet_filter::packet_action handle_outbound_icmp(const std::optional<icmp_error_quote>& quote)
        {
            const auto mode = quote && quote->source_port == dns_port && dns_proxy_mode()
                ? dns_routing_mode::proxy
                : dns_routing_mode::direct;

            const auto action = decide_icmp_error(mode, quote,
                [this](const uint16_t client_port) { return udp_redirect_for<AddrT>().is_active_endpoint(client_port); });

            switch (action)
            {
            case icmp_error_action::drop_dns_answer:
                dns_answer_icmp_errors_.fetch_add(1, std::memory_order_relaxed);
                if (!dns_answer_icmp_error_logged_.test_and_set(std::memory_order_relaxed))
                {
                    NETLIB_LOG(log_level::info,
                        "DNS routing: dropped an ICMP error about a DNS answer instead of sending it to the DNS server "
                        "(the client's socket had closed before the answer from the DNS proxy arrived, and the error "
                        "quotes the answer). Further occurrences are counted.");
                }
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };

            case icmp_error_action::drop_proxied_udp_reply:
                proxied_udp_icmp_errors_.fetch_add(1, std::memory_order_relaxed);
                if (!proxied_udp_icmp_error_logged_.test_and_set(std::memory_order_relaxed))
                {
                    NETLIB_LOG(log_level::info,
                        "Dropped an ICMP error about a proxied UDP reply instead of sending it to the remote peer "
                        "(the application's socket on port {} had closed before the reply from the proxy arrived, "
                        "and the error quotes the reply). Further occurrences are counted.",
                        quote->destination_port.value_or(0));
                }
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };

            case icmp_error_action::pass:
                break;
            }

            return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
        }

        /// Maps tcp_local_redirect's result for a listener segment to the policy's outcome.
        template <typename Result>
        static listener_segment_outcome to_listener_segment_outcome(const Result result) noexcept
        {
            switch (result)
            {
            case Result::translated:
                return listener_segment_outcome::translated;
            case Result::recently_reset:
                return listener_segment_outcome::recently_reset;
            case Result::unknown:
                break;
            }
            return listener_segment_outcome::unknown;
        }

        /**
         * @brief Applies decide_tcp_listener_segment() to a segment from a local TCP listener:
         *        re-inject it when translated, otherwise drop it, quietly when it belongs to a
         *        connection that was just aborted with RST.
         */
        template <typename Result>
        packet_filter::packet_action handle_tcp_listener_segment(netlib::ndisapi::intermediate_buffer& buffer,
            const Result result)
        {
            switch (decide_tcp_listener_segment(to_listener_segment_outcome(result)))
            {
            case listener_segment_action::revert:
                log_packet_to_pcap(buffer);
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::revert };
            case listener_segment_action::drop_quietly:
                listener_segments_after_reset_.fetch_add(1, std::memory_order_relaxed);
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
            case listener_segment_action::drop_reported:
                break;
            }

            note_untranslated_listener_reply();
            return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
        }

        /// Records a UDP relay endpoint returned by a SOCKS5 server (see udp_relay_on_dns_port_).
        void note_udp_relay_endpoint(const uint16_t relay_port)
        {
            if (relay_port == dns_port && !udp_relay_on_dns_port_.exchange(true, std::memory_order_seq_cst))
            {
                NETLIB_LOG(log_level::info,
                    "A SOCKS5 server returned a UDP relay on port 53. UDP DNS addressed to a SOCKS5 server's own "
                    "address is now exempted from the DNS policy only when it comes from ProxiFyre itself, as "
                    "determined from the cached connection table.");
            }
        }

        /// True when DNS routing is in Proxy mode.
        bool dns_proxy_mode()
        {
            std::shared_lock lock(lock_);
            return dns_mode_ == dns_routing_mode::proxy;
        }

        /**
         * @brief Whether a resolved owner is ProxiFyre itself; nullopt when the owner is unknown
         *        (no owner, or the shared unresolved default owner).
         *
         * The owner comes from process_lookup's cached tables, which are replaced only by
         * actualize() when the resolver thread processes deferred packets, so a row for one of
         * ProxiFyre's own sockets that has since closed can still be found if another process
         * reuses that local port before the next refresh. The check is therefore consulted only
         * when the packet can actually be ProxiFyre's own (is_upstream_exemption_candidate()):
         * for UDP, only after a SOCKS5 server has returned a relay on port 53, because the relay
         * endpoint is the only destination of ProxiFyre's UDP traffic to a SOCKS5 server's address
         * that can reach the guard (listener replies are handled before any DNS decision).
         * The residual race is limited to that case (docs/configuration.md, "Recursion and
         * ProxiFyre's own traffic").
         */
        static std::optional<bool> sender_is_proxifyre(const std::shared_ptr<iphelper::network_process>& owner) noexcept
        {
            if (!owner || !owner->resolved)
                return std::nullopt;
            return owner->id == ::GetCurrentProcessId();
        }

        /**
         * @brief Applies the global DNS policy to an outbound packet addressed to
         *        @p destination : @p destination_port. Non-DNS packets return not_dns without
         *        taking any lock.
         *
         * @param postponed The packet is being processed by the deferred-resolve thread with a
         *        refreshed connection table; the result is then never `defer`.
         * @param sender_lookup (bool refresh) -> std::optional<bool>: whether the packet's sender
         *        is ProxiFyre (see sender_is_proxifyre()). Called only for packets addressed to a
         *        configured SOCKS5 server in Proxy mode, and never while lock_ is held.
         */
        template <typename AddrT, dns_transport Transport, typename SenderLookup>
        dns_route<AddrT> decide_dns(const AddrT& destination, const uint16_t destination_port, const bool postponed,
            SenderLookup&& sender_lookup)
        {
            if (destination_port != dns_port)
                return {};

            constexpr auto v4 = std::is_same_v<AddrT, net::ip_address_v4>;

            dns_proxy_target target;
            bool destination_matches_upstream = false;
            bool relays_stopping = false;
            std::optional<net::ip_endpoint<AddrT>> server_override;
            {
                std::shared_lock lock(lock_);

                if (dns_mode_ == dns_routing_mode::direct)
                    return { decide_dns_route(dns_mode_, destination_port, dns_upstream_guard::apply_policy, {}), std::nullopt };

                target.selected = dns_proxy_id_.has_value() && *dns_proxy_id_ < proxy_protocols_.size();
                if (target.selected)
                {
                    const auto id = *dns_proxy_id_;
                    target.transport_supported = Transport == dns_transport::tcp
                        ? protocol_supports_tcp(proxy_protocols_[id])
                        : protocol_supports_udp(proxy_protocols_[id]);
                    target.family_supported = id >= proxy_address_families_.size() ||
                        (v4 ? family_supports_ipv4(proxy_address_families_[id]) : family_supports_ipv6(proxy_address_families_[id]));
                    target.listener_port = dns_listener_port_locked<AddrT, Transport>();
                }

                relays_stopping = dns_udp_relays_stopping_;
                target.override_configured = dns_server_override_v4_.has_value() || dns_server_override_v6_.has_value();
                target.override_family_matches = dns_server_override_for<AddrT>().has_value();
                server_override = dns_server_override_for<AddrT>();
                destination_matches_upstream = is_upstream_destination_locked<AddrT, Transport>(destination, destination_port);
            }

            // Only a packet that can be ProxiFyre's own needs the sender check; for UDP that
            // requires a SOCKS5 server to have returned a relay on port 53.
            const bool exemption_candidate = is_upstream_exemption_candidate(Transport,
                udp_relay_on_dns_port_.load(std::memory_order_seq_cst), destination_matches_upstream);

            // The DNS mode and proxy selection cannot change while the router runs
            // (set_dns_routing() refuses), so releasing lock_ before the process lookup is safe.
            const auto guard = decide_dns_upstream_guard(exemption_candidate,
                exemption_candidate ? sender_lookup(postponed) : std::optional<bool>{}, postponed);

            auto decision = decide_dns_route(dns_routing_mode::proxy, destination_port, guard, target);
            // While the router stops, the DNS relays are gone on purpose: not worth a warning.
            if (Transport == dns_transport::udp && relays_stopping &&
                decision.reason == dns_block_reason::listener_unavailable)
                decision.reason = dns_block_reason::service_stopping;
            return { decision, decision.action == dns_route_action::proxy ? server_override : std::nullopt };
        }

        /**
         * @brief Accounts for a DNS packet dropped by the Proxy-mode policy. The first drop of
         *        each (family, transport, reason) is described once; the running count is
         *        reported by the resolver thread at a throttled rate.
         */
        template <typename AddrT, dns_transport Transport>
        void note_dns_block(const dns_block_reason reason)
        {
            // Expected while stopping (stop_dns_udp_relays()): neither counted nor reported.
            if (reason == dns_block_reason::service_stopping)
                return;

            dns_blocked_packets_.fetch_add(1, std::memory_order_relaxed);

            const auto family_index = std::is_same_v<AddrT, net::ip_address_v4> ? 0u : 1u;
            const auto transport_index = Transport == dns_transport::tcp ? 0u : 1u;
            const auto index = (static_cast<size_t>(reason) * 4) + family_index * 2 + transport_index;
            if (index < dns_block_reason_logged_.size() &&
                !dns_block_reason_logged_[index].test_and_set(std::memory_order_relaxed))
            {
                NETLIB_LOG(log_level::warning,
                    "DNS routing: blocking {} {} DNS traffic (port 53) instead of sending it directly: {}.",
                    family_index == 0 ? "IPv4" : "IPv6", transport_index == 0 ? "TCP" : "UDP", proxy::to_string(reason));
            }
        }

        /**
         * @brief Handles an outbound UDP datagram addressed to port 53 according to @p route.
         *
         * In Proxy mode the datagram is redirected to the DNS relay's local listener via the
         * existing socks5_udp_local_redirect, which also writes the SOCKS5 UDP header. With a
         * server override the header carries the override while the IP header keeps the
         * original destination. The relay sends the query through its shared SOCKS5 association
         * and answers the client as the server it queried (socks5_dns_udp_relay.h). The source
         * port is recorded in dns_udp_clients_, which is what authorizes the relay to accept
         * datagrams from it. Anything that cannot be redirected is dropped, never passed.
         */
        template <typename AddrT>
        packet_filter::packet_action handle_dns_udp(netlib::ndisapi::intermediate_buffer& buffer,
            const dns_route<AddrT>& route, const AddrT& destination, const uint16_t source_port,
            const uint16_t destination_port, const uint8_t* payload, const size_t payload_size)
        {
            using action_type = packet_filter::packet_action::action_type;

            if (route.decision.action == dns_route_action::pass)
                return packet_filter::packet_action{ action_type::pass };

            if (route.decision.action == dns_route_action::block)
            {
                note_dns_block<AddrT, dns_transport::udp>(route.decision.reason);
                return packet_filter::packet_action{ action_type::drop };
            }

            if (route.decision.action != dns_route_action::proxy)
            {
                // Unreachable: `defer` is handled by the caller (queued for deferred resolution)
                // and decide_dns() returns no other action for port 53. Fail closed regardless.
                note_dns_block<AddrT, dns_transport::udp>(dns_block_reason::redirect_failed);
                return packet_filter::packet_action{ action_type::drop };
            }

            // The DNS relay multiplexes queries by message ID (socks5_dns_udp_relay.h); a datagram
            // too short to carry a DNS header cannot be relayed.
            if (!dns_message_id(payload, payload_size))
            {
                note_dns_block<AddrT, dns_transport::udp>(dns_block_reason::not_dns_message);
                return packet_filter::packet_action{ action_type::drop };
            }

            auto& redirect = udp_redirect_for<AddrT>();
            const auto is_new_endpoint = redirect.is_new_endpoint(buffer);

            if (!redirect.process_client_to_server_packet(buffer, htons(route.decision.listener_port), route.server_override))
            {
                note_dns_block<AddrT, dns_transport::udp>(dns_block_reason::redirect_failed);
                return packet_filter::packet_action{ action_type::drop };
            }

            {
                std::scoped_lock lock(dns_udp_clients_lock_);
                dns_udp_clients_for<AddrT>().insert_or_assign(source_port, std::chrono::steady_clock::now());
            }

            if (is_new_endpoint)
            {
                NETLIB_LOG(log_level::debug, "Redirecting DNS over UDP from local port {} to {} via the DNS proxy",
                    source_port, route.server_override
                        ? route.server_override->to_string()
                        : net::ip_endpoint<AddrT>{ destination, destination_port }.to_string());
            }

            if constexpr (std::is_same_v<AddrT, net::ip_address_v4>)
                dns_udp_redirected_v4_.fetch_add(1, std::memory_order_relaxed);
            else
                dns_udp_redirected_v6_.fetch_add(1, std::memory_order_relaxed);

            log_packet_to_pcap(buffer);
            return packet_filter::packet_action{ action_type::revert };
        }

        /**
         * @brief Handles an outbound TCP segment addressed to port 53 according to @p route.
         *
         * In Proxy mode the connection is redirected to the DNS proxy's local TCP listener via
         * the existing tcp_local_redirect. The source-port mapper records the effective upstream
         * destination (the override, when configured) for the SOCKS5 CONNECT, while the packets
         * the application sees keep the original destination. Segments that cannot be
         * redirected (for example of a connection opened before ProxiFyre started) are dropped.
         */
        template <typename AddrT>
        packet_filter::packet_action handle_dns_tcp(netlib::ndisapi::intermediate_buffer& buffer,
            const dns_route<AddrT>& route, const AddrT& destination, const uint16_t source_port,
            const uint16_t destination_port, const uint8_t tcp_flags)
        {
            using action_type = packet_filter::packet_action::action_type;

            if (route.decision.action == dns_route_action::pass)
                return packet_filter::packet_action{ action_type::pass };

            if (route.decision.action == dns_route_action::block)
            {
                note_dns_block<AddrT, dns_transport::tcp>(route.decision.reason);
                return packet_filter::packet_action{ action_type::drop };
            }

            if (route.decision.action != dns_route_action::proxy)
            {
                // Unreachable: `defer` is handled by the caller (queued for deferred resolution)
                // and decide_dns() returns no other action for port 53. Fail closed regardless.
                note_dns_block<AddrT, dns_transport::tcp>(dns_block_reason::redirect_failed);
                return packet_filter::packet_action{ action_type::drop };
            }

            if ((tcp_flags & (TH_SYN | TH_ACK)) == TH_SYN)
            {
                const auto upstream_destination = route.server_override
                    ? *route.server_override
                    : net::ip_endpoint<AddrT>{ destination, destination_port };

                {
                    std::scoped_lock lock(tcp_mapper_lock_for<AddrT>());
                    tcp_mapper_for<AddrT>()[source_port] =
                        tcp_mapper_entry_t<AddrT>{ std::chrono::steady_clock::now(), upstream_destination };
                }

                NETLIB_LOG(log_level::debug, "Redirecting DNS over TCP from local port {} to {} via the DNS proxy",
                    source_port, upstream_destination.to_string());
            }

            if (!tcp_redirect_for<AddrT>().process_client_to_server_packet(buffer, htons(route.decision.listener_port)))
            {
                note_dns_block<AddrT, dns_transport::tcp>(dns_block_reason::redirect_failed);
                return packet_filter::packet_action{ action_type::drop };
            }

            log_packet_to_pcap(buffer);
            return packet_filter::packet_action{ action_type::revert };
        }

        /**
         * @brief Bytes of the UDP payload of an IPv4/IPv6 frame that are actually captured.
         */
        static size_t captured_udp_payload_size(const netlib::ndisapi::intermediate_buffer& buffer, const void* udp_header) noexcept
        {
            const auto* const start = reinterpret_cast<const uint8_t*>(udp_header);
            const auto* const end = buffer.m_IBuffer + buffer.m_Length;
            if (start < buffer.m_IBuffer || start + sizeof(udphdr) > end)
                return 0;

            const auto declared = static_cast<size_t>(ntohs(static_cast<const udphdr*>(udp_header)->length));
            const auto captured = static_cast<size_t>(end - start);
            const auto udp_size = std::min(declared, captured);
            return udp_size > sizeof(udphdr) ? udp_size - sizeof(udphdr) : 0;
        }

        /**
         * @brief The IPv4-mapped IPv6 form of an IPv4 SOCKS5 server endpoint, which IPv6 sockets
         *        use to reach it (as the proxy's IPv6 listeners do; see add_socks5_proxy()).
         */
        static net::ip_endpoint<net::ip_address_v6> ipv4_mapped(const net::ip_endpoint<net::ip_address_v4>& upstream)
        {
            in6_addr mapped{};
            mapped.u.Byte[10] = 0xff;
            mapped.u.Byte[11] = 0xff;
            const in_addr address = upstream.ip;
            memcpy(&mapped.u.Byte[12], &address, sizeof(address));
            return { net::ip_address_v6{ mapped }, upstream.port };
        }

        /**
         * @brief Creates and starts a DNS relay for family @p AddrT through SOCKS5 server
         *        @p upstream. Its listener accepts only source ports the router recently redirected
         *        to it (dns_udp_clients_), and every relay endpoint it is given is reported to the
         *        recursion guard. Returns null when the relay cannot be started.
         */
        template <typename AddrT>
        std::unique_ptr<socks5_dns_udp_relay<AddrT>> make_dns_udp_relay(const net::ip_endpoint<AddrT>& upstream,
            const proxy_session_settings& settings, const std::optional<net::ip_endpoint<AddrT>>& server_override)
        {
            try
            {
                auto relay = std::make_unique<socks5_dns_udp_relay<AddrT>>(upstream, settings.credentials,
                    settings.upstream_options, server_override,
                    [this](const uint16_t port)
                    {
                        std::scoped_lock lock(dns_udp_clients_lock_);
                        const auto& clients = dns_udp_clients_for<AddrT>();
                        const auto it = clients.find(port);
                        return it != clients.end() &&
                            std::chrono::steady_clock::now() - it->second <= udp_mapper_entry_ttl_;
                    },
                    [this](const net::ip_endpoint<AddrT>& relay_endpoint)
                    {
                        note_udp_relay_endpoint(relay_endpoint.port);
                    },
                    log_level_, log_stream_);

                if (relay->start())
                    return relay;
            }
            catch (const std::exception& e)
            {
                NETLIB_LOG(log_level::error, "DNS routing: failed to create the {} DNS relay: {}",
                    std::is_same_v<AddrT, net::ip_address_v4> ? "IPv4" : "IPv6", e.what());
                return nullptr;
            }

            NETLIB_LOG(log_level::error, "DNS routing: the {} DNS relay could not be started; UDP DNS of this "
                "family is blocked.", std::is_same_v<AddrT, net::ip_address_v4> ? "IPv4" : "IPv6");
            return nullptr;
        }

        /**
         * @brief Starts the DNS proxy's UDP relays (one shared SOCKS5 UDP association per address
         *        family) in Proxy mode, for the families the selected proxy carries over UDP. The
         *        IPv6 relay mirrors the proxy's IPv6 UDP listener and runs only while it does.
         *        Called from start() under lifecycle_mutex_, before the driver filters are
         *        installed, so the filter plan uses the relays' listener ports. A relay that cannot
         *        be started leaves UDP DNS of its family blocked, never direct.
         */
        void start_dns_udp_relays()
        {
            // A stop() that did not finish (for example stop_filter() threw) must leave neither
            // stopped relays registered nor UDP DNS silently blocked after this start.
            release_dns_udp_relays();

            std::optional<net::ip_endpoint<net::ip_address_v4>> upstream;
            proxy_session_settings settings;
            std::optional<net::ip_endpoint<net::ip_address_v4>> override_v4;
            std::optional<net::ip_endpoint<net::ip_address_v6>> override_v6;
            bool ipv4 = false;
            bool ipv6 = false;
            {
                std::shared_lock lock(lock_);
                if (dns_mode_ != dns_routing_mode::proxy || !dns_proxy_id_)
                    return;

                const auto id = *dns_proxy_id_;
                if (id >= proxy_upstreams_.size() || id >= proxy_session_settings_.size() ||
                    id >= proxy_protocols_.size() || !protocol_supports_udp(proxy_protocols_[id]))
                    return;

                upstream = proxy_upstreams_[id];
                settings = proxy_session_settings_[id];
                override_v4 = dns_server_override_v4_;
                override_v6 = dns_server_override_v6_;
                const auto families = id < proxy_address_families_.size()
                    ? proxy_address_families_[id]
                    : supported_address_families::all;
                ipv4 = family_supports_ipv4(families);
                ipv6 = family_supports_ipv6(families) && id < proxy_servers_v6_.size() && proxy_servers_v6_[id].second;
            }

            auto relay_v4 = ipv4 ? make_dns_udp_relay<net::ip_address_v4>(*upstream, settings, override_v4) : nullptr;
            auto relay_v6 = ipv6
                ? make_dns_udp_relay<net::ip_address_v6>(ipv4_mapped(*upstream), settings, override_v6)
                : nullptr;

            std::unique_lock lock(lock_);
            dns_udp_relay_v4_ = std::move(relay_v4);
            dns_udp_relay_v6_ = std::move(relay_v6);
        }

        /**
         * @brief Stops the DNS relays. New UDP DNS is blocked first; the relays stay registered
         *        (until release_dns_udp_relays()) so their listener ports are still recognized and
         *        answers they send while stopping are translated rather than passed. Their threads
         *        are joined without lock_ held. Called under lifecycle_mutex_, which also
         *        serializes every write of the relay pointers.
         */
        void stop_dns_udp_relays()
        {
            socks5_dns_udp_relay<net::ip_address_v4>* relay_v4;
            socks5_dns_udp_relay<net::ip_address_v6>* relay_v6;
            {
                std::unique_lock lock(lock_);
                dns_udp_relays_stopping_ = true;
                relay_v4 = dns_udp_relay_v4_.get();
                relay_v6 = dns_udp_relay_v6_.get();
            }

            if (relay_v4)
                relay_v4->stop();
            if (relay_v6)
                relay_v6->stop();
        }

        /**
         * @brief Destroys the stopped DNS relays and ends the stopping state. Called once no
         *        packet is processed any more (the packet filter and the resolver thread have
         *        stopped, or never started), under lifecycle_mutex_.
         */
        void release_dns_udp_relays()
        {
            std::unique_ptr<socks5_dns_udp_relay<net::ip_address_v4>> released_v4;
            std::unique_ptr<socks5_dns_udp_relay<net::ip_address_v6>> released_v6;
            {
                std::unique_lock lock(lock_);
                released_v4 = std::move(dns_udp_relay_v4_);
                released_v6 = std::move(dns_udp_relay_v6_);
                dns_udp_relays_stopping_ = false;
            }
        }

        /**
         * @brief Removes the DNS policy's driver filters from an earlier start(), and the ICMP
         *        error filters (install_icmp_error_filters()). They are the only REDIRECT filters
         *        this router installs; every other static filter is PASS.
         */
        void remove_dns_filters()
        {
            const auto is_dns_filter = [](const auto& filter) { return filter.get_action() == ndisapi::action_t::redirect; };
            static_filters_.remove_filters_if<net::ip_address_v4>(
                [&is_dns_filter](const ndisapi::filter<net::ip_address_v4>& filter) { return is_dns_filter(filter); });
            static_filters_.remove_filters_if<net::ip_address_v6>(
                [&is_dns_filter](const ndisapi::filter<net::ip_address_v6>& filter) { return is_dns_filter(filter); });
            icmp_error_filter_installed_ = { false, false };
        }

        /// Whether an IPv4 and an IPv6 UDP listener of a proxy exist. Caller holds lock_.
        [[nodiscard]] std::pair<bool, bool> udp_listeners_present_locked() const
        {
            const auto has_udp = [](const auto& servers)
            {
                return std::ranges::any_of(servers, [](const auto& proxy) { return proxy.second != nullptr; });
            };
            return { has_udp(proxy_servers_), has_udp(proxy_servers_v6_) };
        }

        /**
         * @brief Installs the REDIRECT driver filters for outbound ICMP and ICMPv6 that
         *        plan_icmp_error_filters() asks for and that are not installed yet, at the front
         *        of the table.
         *
         * They are ahead of the ICMP PASS filter and the LAN-bypass PASS filters, so an ICMP
         * error about a reply a listener delivered reaches handle_outbound_icmp() whatever its
         * destination. Called from install_dns_filters() on start(), after remove_dns_filters()
         * removed the filters of an earlier run, and from add_socks5_proxy() when a UDP listener
         * is added to a running router; a filter already installed is kept, so there is no
         * moment without it. Called under lifecycle_mutex_.
         *
         * @param mode The DNS routing mode the router runs with.
         * @param extra_ipv4_udp, extra_ipv6_udp UDP listeners about to be added that are not in
         *        proxy_servers_ yet.
         * @return false when a filter could not be installed.
         */
        bool install_icmp_error_filters(const dns_routing_mode mode, const bool extra_ipv4_udp = false,
            const bool extra_ipv6_udp = false)
        {
            std::pair<bool, bool> udp_listeners{};
            {
                std::shared_lock lock(lock_);
                udp_listeners = udp_listeners_present_locked();
            }

            for (const auto family : plan_icmp_error_filters(mode, udp_listeners.first || extra_ipv4_udp,
                     udp_listeners.second || extra_ipv6_udp))
            {
                auto& installed = icmp_error_filter_installed_[family == dns_family::ipv4 ? 0 : 1];
                if (installed)
                    continue;

                const auto add = [this](auto filter, const uint8_t protocol) -> bool
                {
                    filter.set_direction(ndisapi::direction_t::out)
                        .set_action(ndisapi::action_t::redirect)
                        .set_protocol(protocol);
                    return static_filters_.add_filter_front(filter);
                };

                const bool added = family == dns_family::ipv4
                    ? add(ndisapi::filter<net::ip_address_v4>{}, static_cast<uint8_t>(IPPROTO_ICMP))
                    : add(ndisapi::filter<net::ip_address_v6>{}, static_cast<uint8_t>(IPPROTO_ICMPV6));

                if (!added)
                {
                    NETLIB_LOG(log_level::error,
                        "Failed to install the {} driver filter for outbound ICMP errors; refusing to continue so a "
                        "DNS answer or a proxied UDP reply cannot leave the computer inside an ICMP error.",
                        family == dns_family::ipv4 ? "IPv4" : "IPv6");
                    return false;
                }
                installed = true;
            }

            return true;
        }

        /**
         * @brief (Re)installs the static driver filters the DNS policy needs (plan_dns_filters()).
         *
         * Runs on every start(): the filters from an earlier run are removed and the current plan
         * is inserted at the front of the table, so the filters stay ahead of LAN-bypass PASS
         * filters added between runs and use the current listener ports and proxy selection. In
         * Direct mode the plan is empty, so earlier filters are only removed. The ICMP error
         * filters (install_icmp_error_filters()) are installed here too: in Proxy mode, and in
         * either mode for each address family with a UDP listener.
         * Called from start() under lifecycle_mutex_.
         *
         * @return false when a filter could not be installed; the caller then fails start()
         *         rather than running with DNS, or a proxied UDP reply inside an ICMP error, able
         *         to bypass the proxy.
         */
        bool install_dns_filters()
        {
            dns_routing_mode mode;
            dns_listener_ports listeners;
            {
                std::shared_lock lock(lock_);
                mode = dns_mode_;
                listeners.tcp4 = dns_listener_port_locked<net::ip_address_v4, dns_transport::tcp>();
                listeners.udp4 = dns_listener_port_locked<net::ip_address_v4, dns_transport::udp>();
                listeners.tcp6 = dns_listener_port_locked<net::ip_address_v6, dns_transport::tcp>();
                listeners.udp6 = dns_listener_port_locked<net::ip_address_v6, dns_transport::udp>();
            }

            remove_dns_filters();

            for (const auto& spec : plan_dns_filters(mode, listeners))
            {
                const auto protocol = static_cast<uint8_t>(spec.transport == dns_transport::tcp ? IPPROTO_TCP : IPPROTO_UDP);
                const auto add = [this, &spec, protocol](auto filter) -> bool
                {
                    filter.set_direction(ndisapi::direction_t::out)
                        .set_action(ndisapi::action_t::redirect)
                        .set_protocol(protocol);
                    if (spec.destination_port)
                        filter.set_dest_port(std::make_pair(*spec.destination_port, *spec.destination_port));
                    if (spec.source_port)
                        filter.set_source_port(std::make_pair(*spec.source_port, *spec.source_port));
                    return static_filters_.add_filter_front(filter);
                };

                const bool added = spec.family == dns_family::ipv4
                    ? add(ndisapi::filter<net::ip_address_v4>{})
                    : add(ndisapi::filter<net::ip_address_v6>{});

                if (!added)
                {
                    NETLIB_LOG(log_level::error,
                        "DNS routing: failed to install the {} {} driver filter for {} port {}; refusing to start so "
                        "DNS cannot bypass the DNS proxy.",
                        spec.family == dns_family::ipv4 ? "IPv4" : "IPv6",
                        spec.transport == dns_transport::tcp ? "TCP" : "UDP",
                        spec.destination_port ? "destination" : "source",
                        spec.destination_port ? *spec.destination_port : spec.source_port.value_or(0));
                    remove_dns_filters();
                    return false;
                }
            }

            // Outbound ICMP has to reach handle_outbound_icmp(): an ICMP error about a DNS answer
            // or a proxied UDP reply quotes it and is addressed to the remote endpoint.
            if (!install_icmp_error_filters(mode))
            {
                remove_dns_filters();
                return false;
            }

            return true;
        }

        /**
         * @brief Processes a UDP packet for possible redirection through a proxy.
         *
         * This function inspects the provided intermediate_buffer, attempts to resolve the associated process,
         * and determines if the UDP packet should be redirected to a proxy port, passed through, or reverted.
         * If the process cannot be resolved and @p postponed is false, the function returns std::nullopt,
         * indicating that the packet should be queued for later processing. If @p postponed is true, a
         * second attempt is made to resolve the process using an updated process table.
         *
         * If the process is associated with a UDP proxy, and the packet is from a new endpoint, the source
         * port is recorded and a redirection is logged. The function then attempts to process the packet for
         * client-to-server redirection. If the packet is from a known proxy port, it attempts to process it
         * for server-to-client redirection.
         *
         * @param buffer Reference to the intermediate_buffer containing the packet data.
         * @param postponed If false, only the current process table is used for lookup. If true, the process
         *        table is refreshed and a second lookup is attempted.
         * @return std::optional<packet_filter::packet_action> indicating the action to take:
         *         - std::nullopt: process could not be resolved (should be queued for later)
         *         - packet_action::revert: packet should be reverted (redirected)
         *         - packet_action::pass: packet should be passed through
         */
        std::optional<packet_filter::packet_action> process_udp_packet(netlib::ndisapi::intermediate_buffer& buffer, const bool postponed)
        {
            auto* const ethernet_header = reinterpret_cast<ether_header_ptr>(buffer.m_IBuffer);
            auto* const ip_header = reinterpret_cast<iphdr_ptr>(ethernet_header + 1);
            const auto* const udp_header = reinterpret_cast<udphdr_ptr>(reinterpret_cast<PUCHAR>(ip_header)
                + sizeof(DWORD) * ip_header->ip_hl);

            // A later IPv4 fragment carries no UDP header: its "ports" are payload, so neither the
            // listener check nor DNS classification may use them (ipv4_transport_header_present()).
            const auto fragment = classify_ipv4_fragment(ntohs(ip_header->ip_off));
            const bool has_ports = ipv4_transport_header_present(fragment);

            // If the packet is from a local UDP listener (a proxy's or the DNS relay's), process
            // for server-to-client redirection. The DNS relay already names the server the client
            // queried in the SOCKS5 header, so its answers need nothing more.
            if (has_ports && is_udp_proxy_port(ntohs(udp_header->th_sport)))
            {
                // A listener reply never belongs on the wire: drop it when it cannot be translated.
                const bool translated = udp_redirect_->process_server_to_client_packet(buffer);
                if (decide_listener_reply(translated) == listener_reply_action::revert)
                {
                    log_packet_to_pcap(buffer);
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::revert };
                }

                note_untranslated_listener_reply();
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
            }

            // Conventional DNS (destination port 53) follows the global DNS policy, before and
            // independently of process attribution and application rules: Direct passes it,
            // Proxy redirects it to the DNS proxy or drops it. Later fragments are not classified.
            if (has_ports)
            {
                if (auto dns = decide_dns<net::ip_address_v4, dns_transport::udp>(
                        net::ip_address_v4{ ip_header->ip_dst }, ntohs(udp_header->th_dport), postponed,
                        [&](const bool refresh)
                        {
                            const net::ip_endpoint<net::ip_address_v4> sender{ ip_header->ip_src, ntohs(udp_header->th_sport) };
                            return sender_is_proxifyre(refresh
                                ? process_lookup_v4_.lookup_process_for_udp<true>(sender)
                                : process_lookup_v4_.lookup_process_for_udp<false>(sender));
                        });
                    dns.decision.action != dns_route_action::not_dns)
                {
                    if (dns.decision.action == dns_route_action::defer)
                        return std::nullopt;

                    dns.decision = apply_fragmentation(dns.decision, fragment == ipv4_fragment::first);
                    return handle_dns_udp<net::ip_address_v4>(buffer, dns, net::ip_address_v4{ ip_header->ip_dst },
                        ntohs(udp_header->th_sport), ntohs(udp_header->th_dport),
                        reinterpret_cast<const uint8_t*>(udp_header + 1), captured_udp_payload_size(buffer, udp_header));
                }
            }

            auto process = process_lookup_v4_.
                lookup_process_for_udp<false>(net::ip_endpoint<net::ip_address_v4>{
                ip_header->ip_src, ntohs(udp_header->th_sport)
            });

            if (!process)
            {
                if (postponed)
                {
                    process = process_lookup_v4_.
                        lookup_process_for_udp<true>(net::ip_endpoint<net::ip_address_v4>{
                        ip_header->ip_src, ntohs(udp_header->th_sport)
                    });
                }
                else
                {
                    return std::nullopt;
                }
            }

            // Excluded or bypassing owners pass; a selection of none marks the owner as bypassing.
            const auto proxy_lookup = route_owner<owner_transport::udp, owner_family::ipv4>(*process,
                [&] { return get_proxy_port<owner_transport::udp, owner_family::ipv4>(process); },
                [this] { return inheritance_epoch(); });

            if (proxy_lookup.action == proxy_port_action::proxy)
            {
                const auto is_new_endpoint = udp_redirect_->is_new_endpoint(buffer);
                const auto source_address = net::ip_address_v4(ip_header->ip_src);
                const auto source_port = ntohs(udp_header->th_sport);
                const auto destination_address = net::ip_address_v4(ip_header->ip_dst);
                const auto destination_port = ntohs(udp_header->th_dport);

                if (udp_redirect_->process_client_to_server_packet(buffer, htons(proxy_lookup.port)))
                {
                    // Refresh authorization for every datagram that was actually redirected. A
                    // SOCKS5 relay expires sooner than the redirect endpoint, so the next packet
                    // must be able to authorize recreation even when the endpoint is not new.
                    {
                        std::scoped_lock lock(udp_mapper_lock_);
                        udp_mapper_.insert_or_assign(source_port, std::chrono::steady_clock::now());
                    }

                    if (is_new_endpoint)
                    {
                        NETLIB_LOG(log_level::debug,
                            "Redirecting UDP {} : {} -> {} : {}",
                            source_address, source_port, destination_address, destination_port);
                    }

                    log_packet_to_pcap(buffer);
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::revert };
                }

            }
            else if (proxy_lookup.action == proxy_port_action::block)
            {
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
            }

            return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
        }

        /**
         * @brief Processes a TCP packet for possible redirection through a proxy.
         *
         * This function inspects the provided intermediate_buffer, attempts to resolve the associated process,
         * and determines if the TCP packet should be redirected to a proxy port, passed through, or reverted.
         * If the process cannot be resolved and @p postponed is false, the function returns std::nullopt,
         * indicating that the packet should be queued for later processing. If @p postponed is true, a
         * second attempt is made to resolve the process using an updated process table.
         *
         * If the process is associated with a TCP proxy, and the packet is a SYN (connection initiation),
         * the source port is mapped to the destination endpoint and a redirection is logged. The function
         * then attempts to process the packet for client-to-server redirection. If the packet is from a
         * known proxy port, it attempts to process it for server-to-client redirection.
         *
         * @param buffer Reference to the intermediate_buffer containing the packet data.
         * @param postponed If false, only the current process table is used for lookup. If true, the process
         *        table is refreshed and a second lookup is attempted.
         * @return std::optional<packet_filter::packet_action> indicating the action to take:
         *         - std::nullopt: process could not be resolved (should be queued for later)
         *         - packet_action::revert: packet should be reverted (redirected)
         *         - packet_action::pass: packet should be passed through
         */
        std::optional<packet_filter::packet_action> process_tcp_packet(netlib::ndisapi::intermediate_buffer& buffer, const bool postponed)
        {
            auto* const ethernet_header = reinterpret_cast<ether_header_ptr>(buffer.m_IBuffer);
            auto* const ip_header = reinterpret_cast<iphdr_ptr>(ethernet_header + 1);
            const auto* const tcp_header = reinterpret_cast<tcphdr_ptr>(reinterpret_cast<PUCHAR>(
                ip_header) +
                sizeof(DWORD) * ip_header->ip_hl);

            // A later IPv4 fragment carries no TCP header: its "ports" are payload, so neither the
            // listener check nor DNS classification may use them (see the UDP path).
            const auto fragment = classify_ipv4_fragment(ntohs(ip_header->ip_off));
            const bool has_ports = ipv4_transport_header_present(fragment);

            // If the packet is from a known proxy port, process for server-to-client redirection
            if (has_ports && is_tcp_proxy_port(ntohs(tcp_header->th_sport)))
            {
                // A listener segment never belongs on the wire: drop it when it cannot be
                // translated (for example after its connection entry expired), instead of letting
                // it reach the real server. tcp_local_redirect tracks the whole close, so ordinary
                // FIN/ACK exchanges are translated.
                // A first fragment cannot be translated on its own (the TCP redirect does not check).
                if (!ipv4_listener_packet_translatable(fragment))
                {
                    note_untranslated_listener_reply();
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
                }

                return handle_tcp_listener_segment(buffer, tcp_redirect_->process_server_to_client_segment(buffer));
            }

            // Conventional DNS over TCP follows the global DNS policy. In Direct mode TCP/53 is
            // now unconditionally direct (previously it was routed like any other TCP traffic of
            // the owning process). Later fragments are not classified.
            if (has_ports)
            {
                if (auto dns = decide_dns<net::ip_address_v4, dns_transport::tcp>(
                        net::ip_address_v4{ ip_header->ip_dst }, ntohs(tcp_header->th_dport), postponed,
                        [&](const bool refresh)
                        {
                            const net::ip_session<net::ip_address_v4> session{ ip_header->ip_src, ip_header->ip_dst,
                                ntohs(tcp_header->th_sport), ntohs(tcp_header->th_dport) };
                            return sender_is_proxifyre(refresh
                                ? process_lookup_v4_.lookup_process_for_tcp<true>(session)
                                : process_lookup_v4_.lookup_process_for_tcp<false>(session));
                        });
                    dns.decision.action != dns_route_action::not_dns)
                {
                    if (dns.decision.action == dns_route_action::defer)
                        return std::nullopt;

                    dns.decision = apply_fragmentation(dns.decision, fragment == ipv4_fragment::first);
                    return handle_dns_tcp<net::ip_address_v4>(buffer, dns, net::ip_address_v4{ ip_header->ip_dst },
                        ntohs(tcp_header->th_sport), ntohs(tcp_header->th_dport), tcp_header->th_flags);
                }
            }

            auto process = process_lookup_v4_.
                lookup_process_for_tcp<false>(net::ip_session<net::ip_address_v4>{
                ip_header->ip_src, ip_header->ip_dst, ntohs(tcp_header->th_sport),
                    ntohs(tcp_header->th_dport)
            });

            if (!process)
            {
                if (postponed)
                {
                    process = process_lookup_v4_.
                        lookup_process_for_tcp<true>(net::ip_session<net::ip_address_v4>{
                        ip_header->ip_src, ip_header->ip_dst, ntohs(tcp_header->th_sport),
                            ntohs(tcp_header->th_dport)
                    });
                }
                else
                {
                    return std::nullopt;
                }
            }

            // Excluded or bypassing owners pass; a selection of none marks the owner as bypassing.
            const auto proxy_lookup = route_owner<owner_transport::tcp, owner_family::ipv4>(*process,
                [&] { return get_proxy_port<owner_transport::tcp, owner_family::ipv4>(process); },
                [this] { return inheritance_epoch(); });

            if (proxy_lookup.action == proxy_port_action::proxy)
            {
                // If this is a SYN packet (connection initiation), map the source port to the destination endpoint
                if ((tcp_header->th_flags & (TH_SYN | TH_ACK)) == TH_SYN)
                {
                    std::scoped_lock lock(tcp_mapper_lock_);
                    tcp_mapper_[ntohs(tcp_header->th_sport)] =
                        tcp_mapper_entry{std::chrono::steady_clock::now(),
                            net::ip_endpoint(net::ip_address_v4(ip_header->ip_dst),
                                ntohs(tcp_header->th_dport))
                        };

                    NETLIB_LOG(log_level::debug,
                        "Redirecting TCP: {} : {} -> {} : {}",
                        net::ip_address_v4(ip_header->ip_src), ntohs(tcp_header->th_sport),
                        net::ip_address_v4(ip_header->ip_dst), ntohs(tcp_header->th_dport));
                }

                // Attempt to process the packet for client-to-server redirection
                if (tcp_redirect_->process_client_to_server_packet(buffer, htons(proxy_lookup.port)))
                {
                    log_packet_to_pcap(buffer);
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::revert };
                }
            }
            else if (proxy_lookup.action == proxy_port_action::block)
            {
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
            }

            // Otherwise, pass the packet through
            return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
        }

        /**
         * @brief Dispatches an IPv6 frame from the packet-filter callback.
         *
         * Mirrors the IPv4 dispatch in the constructor's filter callback: locates the
         * transport header (skipping IPv6 extension headers), passes broadcast/multicast
         * UDP through untouched, and routes TCP/UDP to the IPv6 process handlers. When a
         * handler cannot resolve the owning process inline, the frame is queued for
         * deferred resolution.
         *
         * @param buffer The intermediate buffer describing the IPv6 frame.
         * @param destination_mac Destination MAC, used to skip broadcast/multicast UDP.
         * @return The packet action to apply.
         */
        packet_filter::packet_action handle_ipv6_filter(netlib::ndisapi::intermediate_buffer& buffer,
                                                        const net::mac_address& destination_mac)
        {
            log_packet_to_pcap(buffer);

            auto* const ethernet_header = reinterpret_cast<ether_header_ptr>(buffer.m_IBuffer);
            auto* const ip_header = reinterpret_cast<ipv6hdr_ptr>(ethernet_header + 1);

            const auto [transport, protocol] =
                net::ipv6_helper::find_transport_header(ip_header, buffer.m_Length - ETHER_HEADER_LENGTH);

            if (transport == nullptr)
            {
                // First fragments carry the transport header (decide_ipv6_fragment()): a local
                // listener's fragmented reply is dropped in every mode, and in DNS Proxy mode a
                // fragmented datagram addressed to port 53 is dropped so DNS is never sent
                // directly. Later fragments carry no ports and cannot be classified, so they are
                // left alone and unrelated fragmented traffic is unaffected.
                if (buffer.m_Length > ETHER_HEADER_LENGTH)
                {
                    const auto first = parse_ipv6_first_fragment(reinterpret_cast<const uint8_t*>(ip_header),
                        buffer.m_Length - ETHER_HEADER_LENGTH);
                    const bool source_is_listener = first &&
                        (first->protocol == IPPROTO_UDP ? is_udp_proxy_port_v6(first->source_port)
                                                        : is_tcp_proxy_port_v6(first->source_port));

                    const bool proxy_mode = ipv6_fragment_needs_dns_mode(first, source_is_listener) && dns_proxy_mode();
                    switch (decide_ipv6_fragment(first, source_is_listener, proxy_mode))
                    {
                    case ipv6_fragment_action::drop_listener_reply:
                        note_untranslated_listener_reply();
                        return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
                    case ipv6_fragment_action::drop_dns:
                        if (first->protocol == IPPROTO_UDP)
                            note_dns_block<net::ip_address_v6, dns_transport::udp>(dns_block_reason::fragmented);
                        else
                            note_dns_block<net::ip_address_v6, dns_transport::tcp>(dns_block_reason::fragmented);
                        return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
                    case ipv6_fragment_action::pass:
                        break;
                    }
                }

                // No usable transport header: either a fragmented IPv6 datagram (which
                // this build deliberately does not rewrite, to avoid corrupting a
                // partially-rewritten datagram) or an unsupported extension chain. Such
                // traffic is passed through UNPROXIED, so a proxied app's fragmented IPv6
                // egress leaks its real source address. Warn once so the limitation is
                // visible at runtime (see README, IPv6 fragmentation note).
                static std::atomic_flag fragment_passthrough_warned;  // NOLINT(clang-diagnostic-unique-object-duplication)
                if (!fragment_passthrough_warned.test_and_set(std::memory_order_relaxed))
                {
                    NETLIB_LOG(log_level::warning,
                        "Fragmented or unsupported IPv6 packet passed through unproxied; "
                        "fragmented IPv6 traffic is not redirected to the SOCKS5 proxy.");
                }
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
            }

            if (protocol == IPPROTO_UDP)
            {
                // skip broadcast and multicast UDP packets
                if (destination_mac.is_broadcast() || destination_mac.is_multicast())
                {
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
                }

                if (const auto result = process_udp_packet_v6(buffer, false))
                {
                    return result.value();
                }
                return enqueue_for_deferred_resolve(buffer);
            }

            if (protocol == IPPROTO_TCP)
            {
                if (const auto result = process_tcp_packet_v6(buffer, false))
                {
                    return result.value();
                }
                return enqueue_for_deferred_resolve(buffer);
            }

            if (protocol == IPPROTO_ICMPV6)
            {
                const auto* const icmp_message = static_cast<const uint8_t*>(transport);
                const auto* const packet_end = reinterpret_cast<const uint8_t*>(ethernet_header) + buffer.m_Length;
                if (icmp_message < packet_end)
                {
                    return handle_outbound_icmp<net::ip_address_v6>(icmpv6_error_quote(icmp_message,
                        static_cast<std::size_t>(packet_end - icmp_message)));
                }
            }

            return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
        }

        /**
         * @brief IPv6 counterpart of process_udp_packet().
         *
         * Behaves identically to the IPv4 handler but parses an IPv6 header (skipping
         * extension headers via ipv6_helper), and uses the IPv6 process lookup, mapper,
         * proxy-port lookup, and redirect objects. See process_udp_packet() for the
         * postponed/return-value contract.
         */
        std::optional<packet_filter::packet_action> process_udp_packet_v6(netlib::ndisapi::intermediate_buffer& buffer, const bool postponed)
        {
            auto* const ethernet_header = reinterpret_cast<ether_header_ptr>(buffer.m_IBuffer);
            auto* const ip_header = reinterpret_cast<ipv6hdr_ptr>(ethernet_header + 1);

            const auto [transport, protocol] =
                net::ipv6_helper::find_transport_header(ip_header, buffer.m_Length - ETHER_HEADER_LENGTH);

            if (transport == nullptr || protocol != IPPROTO_UDP)
            {
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
            }

            const auto* const udp_header = static_cast<udphdr_ptr>(transport);

            // If the packet is from a local UDP listener (a proxy's or the DNS relay's), process
            // for server-to-client redirection, as on the IPv4 path.
            if (is_udp_proxy_port_v6(ntohs(udp_header->th_sport)))
            {
                // A listener reply never belongs on the wire: drop it when it cannot be translated.
                const bool translated = udp_redirect_v6_->process_server_to_client_packet(buffer);
                if (decide_listener_reply(translated) == listener_reply_action::revert)
                {
                    log_packet_to_pcap(buffer);
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::revert };
                }

                note_untranslated_listener_reply();
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
            }

            // Conventional DNS follows the global DNS policy (mirrors the IPv4 path).
            if (const auto dns = decide_dns<net::ip_address_v6, dns_transport::udp>(
                    net::ip_address_v6{ ip_header->ip6_dst }, ntohs(udp_header->th_dport), postponed,
                    [&](const bool refresh)
                    {
                        const net::ip_endpoint<net::ip_address_v6> sender{ ip_header->ip6_src, ntohs(udp_header->th_sport) };
                        return sender_is_proxifyre(refresh
                            ? process_lookup_v6_.lookup_process_for_udp<true>(sender)
                            : process_lookup_v6_.lookup_process_for_udp<false>(sender));
                    });
                dns.decision.action != dns_route_action::not_dns)
            {
                if (dns.decision.action == dns_route_action::defer)
                    return std::nullopt;
                return handle_dns_udp<net::ip_address_v6>(buffer, dns, net::ip_address_v6{ ip_header->ip6_dst },
                    ntohs(udp_header->th_sport), ntohs(udp_header->th_dport),
                    reinterpret_cast<const uint8_t*>(udp_header + 1), captured_udp_payload_size(buffer, udp_header));
            }

            auto process = process_lookup_v6_.
                lookup_process_for_udp<false>(net::ip_endpoint<net::ip_address_v6>{
                ip_header->ip6_src, ntohs(udp_header->th_sport)
            });

            if (!process)
            {
                if (postponed)
                {
                    process = process_lookup_v6_.
                        lookup_process_for_udp<true>(net::ip_endpoint<net::ip_address_v6>{
                        ip_header->ip6_src, ntohs(udp_header->th_sport)
                    });
                }
                else
                {
                    return std::nullopt;
                }
            }

            // Excluded or bypassing owners pass; a selection of none marks the owner as bypassing.
            const auto proxy_lookup = route_owner<owner_transport::udp, owner_family::ipv6>(*process,
                [&] { return get_proxy_port<owner_transport::udp, owner_family::ipv6>(process); },
                [this] { return inheritance_epoch(); });

            if (proxy_lookup.action == proxy_port_action::proxy)
            {
                const auto is_new_endpoint = udp_redirect_v6_->is_new_endpoint(buffer);
                const auto source_address = std::string{ net::ip_address_v6{ip_header->ip6_src} };
                const auto source_port = ntohs(udp_header->th_sport);
                const auto destination_address = std::string{ net::ip_address_v6{ip_header->ip6_dst} };
                const auto destination_port = ntohs(udp_header->th_dport);

                if (udp_redirect_v6_->process_client_to_server_packet(buffer, htons(proxy_lookup.port)))
                {
                    {
                        std::scoped_lock lock(udp_mapper_v6_lock_);
                        udp_mapper_v6_.insert_or_assign(source_port, std::chrono::steady_clock::now());
                    }

                    if (is_new_endpoint)
                    {
                        NETLIB_LOG(log_level::debug,
                            "Redirecting UDP6 {} : {} -> {} : {}",
                            source_address, source_port, destination_address, destination_port);
                    }

                    log_packet_to_pcap(buffer);
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::revert };
                }
            }
            else if (proxy_lookup.action == proxy_port_action::block)
            {
                static std::atomic_flag warned = ATOMIC_FLAG_INIT; // NOLINT(clang-diagnostic-exit-time-destructors, clang-diagnostic-unique-object-duplication)
                if (!warned.test_and_set(std::memory_order_relaxed))
                {
                    NETLIB_LOG(log_level::warning,
                        "Blocking IPv6 UDP traffic for a matched process because the selected proxy does not support IPv6 destinations.");
                }

                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
            }

            return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
        }

        /**
         * @brief IPv6 counterpart of process_tcp_packet().
         *
         * Behaves identically to the IPv4 handler but parses an IPv6 header (skipping
         * extension headers via ipv6_helper), and uses the IPv6 process lookup, mapper,
         * proxy-port lookup, and redirect objects. See process_tcp_packet() for the
         * postponed/return-value contract.
         */
        std::optional<packet_filter::packet_action> process_tcp_packet_v6(netlib::ndisapi::intermediate_buffer& buffer, const bool postponed)
        {
            auto* const ethernet_header = reinterpret_cast<ether_header_ptr>(buffer.m_IBuffer);
            auto* const ip_header = reinterpret_cast<ipv6hdr_ptr>(ethernet_header + 1);

            const auto [transport, protocol] =
                net::ipv6_helper::find_transport_header(ip_header, buffer.m_Length - ETHER_HEADER_LENGTH);

            if (transport == nullptr || protocol != IPPROTO_TCP)
            {
                return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
            }

            const auto* const tcp_header = static_cast<tcphdr_ptr>(transport);

            // If the packet is from a known proxy port, process for server-to-client redirection
            if (is_tcp_proxy_port_v6(ntohs(tcp_header->th_sport)))
            {
                // A listener segment never belongs on the wire: drop it when it cannot be
                // translated (for example after its connection entry expired), instead of letting
                // it reach the real server. tcp_local_redirect tracks the whole close, so ordinary
                // FIN/ACK exchanges are translated.
                return handle_tcp_listener_segment(buffer, tcp_redirect_v6_->process_server_to_client_segment(buffer));
            }

            // Conventional DNS over TCP follows the global DNS policy (mirrors the IPv4 path).
            if (const auto dns = decide_dns<net::ip_address_v6, dns_transport::tcp>(
                    net::ip_address_v6{ ip_header->ip6_dst }, ntohs(tcp_header->th_dport), postponed,
                    [&](const bool refresh)
                    {
                        const net::ip_session<net::ip_address_v6> session{ ip_header->ip6_src, ip_header->ip6_dst,
                            ntohs(tcp_header->th_sport), ntohs(tcp_header->th_dport) };
                        return sender_is_proxifyre(refresh
                            ? process_lookup_v6_.lookup_process_for_tcp<true>(session)
                            : process_lookup_v6_.lookup_process_for_tcp<false>(session));
                    });
                dns.decision.action != dns_route_action::not_dns)
            {
                if (dns.decision.action == dns_route_action::defer)
                    return std::nullopt;
                return handle_dns_tcp<net::ip_address_v6>(buffer, dns, net::ip_address_v6{ ip_header->ip6_dst },
                    ntohs(tcp_header->th_sport), ntohs(tcp_header->th_dport), tcp_header->th_flags);
            }

            auto process = process_lookup_v6_.
                lookup_process_for_tcp<false>(net::ip_session<net::ip_address_v6>{
                ip_header->ip6_src, ip_header->ip6_dst, ntohs(tcp_header->th_sport),
                    ntohs(tcp_header->th_dport)
            });

            if (!process)
            {
                if (postponed)
                {
                    process = process_lookup_v6_.
                        lookup_process_for_tcp<true>(net::ip_session<net::ip_address_v6>{
                        ip_header->ip6_src, ip_header->ip6_dst, ntohs(tcp_header->th_sport),
                            ntohs(tcp_header->th_dport)
                    });
                }
                else
                {
                    return std::nullopt;
                }
            }

            // Excluded or bypassing owners pass; a selection of none marks the owner as bypassing.
            const auto proxy_lookup = route_owner<owner_transport::tcp, owner_family::ipv6>(*process,
                [&] { return get_proxy_port<owner_transport::tcp, owner_family::ipv6>(process); },
                [this] { return inheritance_epoch(); });

            if (proxy_lookup.action == proxy_port_action::proxy)
            {
                // If this is a SYN packet (connection initiation), map the source port to the destination endpoint
                if ((tcp_header->th_flags & (TH_SYN | TH_ACK)) == TH_SYN)
                {
                    std::scoped_lock lock(tcp_mapper_v6_lock_);
                    tcp_mapper_v6_[ntohs(tcp_header->th_sport)] =
                        tcp_mapper_entry_v6{
                            std::chrono::steady_clock::now(),
                            net::ip_endpoint(net::ip_address_v6(ip_header->ip6_dst),
                                ntohs(tcp_header->th_dport))
                        };

                    NETLIB_LOG(log_level::debug,
                        "Redirecting TCP6: {} : {} -> {} : {}",
                        std::string{ net::ip_address_v6{ip_header->ip6_src} }, ntohs(tcp_header->th_sport),
                        std::string{ net::ip_address_v6{ip_header->ip6_dst} }, ntohs(tcp_header->th_dport));
                }

                // Attempt to process the packet for client-to-server redirection
                if (tcp_redirect_v6_->process_client_to_server_packet(buffer, htons(proxy_lookup.port)))
                {
                    log_packet_to_pcap(buffer);
                    return packet_filter::packet_action{ packet_filter::packet_action::action_type::revert };
                }
            }
            else if (proxy_lookup.action == proxy_port_action::block)
            {
                static std::atomic_flag warned = ATOMIC_FLAG_INIT; // NOLINT(clang-diagnostic-exit-time-destructors, clang-diagnostic-unique-object-duplication)
                if (!warned.test_and_set(std::memory_order_relaxed))
                {
                    NETLIB_LOG(log_level::warning,
                        "Blocking IPv6 TCP traffic for a matched process because the selected proxy does not support IPv6 destinations.");
                }

                return packet_filter::packet_action{ packet_filter::packet_action::action_type::drop };
            }

            return packet_filter::packet_action{ packet_filter::packet_action::action_type::pass };
        }

        /**
         * @brief Logs a single packet to the pcap logger.
         *
         * This function logs a single packet to the pcap logger if it is available.
         *
         * @param packet The packet to be logged.
         */
        void log_packet_to_pcap(const INTERMEDIATE_BUFFER& packet) {
            if (pcap_logger_) {
                pcap_logger_.value() << packet;
            }
        }

        /**
         * @brief Sends a queue of packets to the network adapters.
         *
         * This method takes a vector of intermediate_buffer pointers and sends them to the network adapters
         * using the underlying packet filter. The packets are sent unsorted, and the number of successfully
         * sent packets is tracked internally.
         *
         * @param packet_queue Reference to a vector of intermediate_buffer pointers to be sent.
         * @return true if the packets were successfully sent to the adapters, false otherwise.
         */
        bool send_packets_to_adapters(std::vector<netlib::ndisapi::intermediate_buffer_pool::intermediate_buffer_ptr>& packet_queue) const
        {
            DWORD packets_success = 0;
            return packet_filter_->SendPacketsToAdaptersUnsorted(
                reinterpret_cast<PINTERMEDIATE_BUFFER*>(packet_queue.data()),
                static_cast<DWORD>(packet_queue.size()),
                &packets_success
            );
        }

        /**
         * @brief Sends a queue of packets to the Microsoft TCP/IP stack (MSTCP).
         *
         * This method takes a vector of intermediate_buffer pointers and sends them to the MSTCP stack
         * using the underlying packet filter. The packets are sent unsorted, and the number of successfully
         * sent packets is tracked internally.
         *
         * @param packet_queue Reference to a vector of intermediate_buffer pointers to be sent.
         * @return true if the packets were successfully sent to MSTCP, false otherwise.
         */
        bool send_packets_to_mstcp(std::vector<netlib::ndisapi::intermediate_buffer_pool::intermediate_buffer_ptr>& packet_queue) const
        {
            DWORD packets_success = 0;
            return packet_filter_->SendPacketsToMstcpUnsorted(
                reinterpret_cast<PINTERMEDIATE_BUFFER*>(packet_queue.data()),
                static_cast<DWORD>(packet_queue.size()),
                &packets_success
            );
        }

        /**
         * @brief Logs and resets the counts of Proxy-mode DNS drops and of listener packets that
         *        were dropped. Called by the resolver thread at a throttled rate, and once more by
         *        stop() so the last counts are not lost.
         * @return Whether anything was reported.
         */
        bool report_listener_and_dns_drops()
        {
            bool reported = false;
            if (const auto blocked = dns_blocked_packets_.exchange(0, std::memory_order_relaxed); blocked != 0)
            {
                reported = true;
                NETLIB_LOG(log_level::warning,
                    "DNS routing: dropped {} DNS packet(s) that could not be sent through the DNS proxy "
                    "(they were not sent directly).", blocked);
            }
            if (const auto untranslated = untranslated_listener_replies_.exchange(0, std::memory_order_relaxed);
                untranslated != 0)
            {
                reported = true;
                NETLIB_LOG(log_level::info,
                    "Dropped {} packet(s) from local proxy listeners that could not be translated back "
                    "(no tracked connection, fragmented, or malformed); they were not sent to the network.",
                    untranslated);
            }
            if (const auto after_reset = listener_segments_after_reset_.exchange(0, std::memory_order_relaxed);
                after_reset != 0)
            {
                reported = true;
                NETLIB_LOG(log_level::debug,
                    "Dropped {} segment(s) from local TCP listeners for connections that had just been reset "
                    "(expected during aborts).", after_reset);
            }
            if (const auto icmp_errors = dns_answer_icmp_errors_.exchange(0, std::memory_order_relaxed);
                icmp_errors != 0)
            {
                reported = true;
                NETLIB_LOG(log_level::debug,
                    "DNS routing: dropped {} ICMP error(s) about DNS answers delivered to sockets that had closed; "
                    "they were not sent to the network.", icmp_errors);
            }
            if (const auto icmp_errors = proxied_udp_icmp_errors_.exchange(0, std::memory_order_relaxed);
                icmp_errors != 0)
            {
                reported = true;
                NETLIB_LOG(log_level::debug,
                    "Dropped {} ICMP error(s) about proxied UDP replies delivered to sockets that had closed; "
                    "they were not sent to the network.", icmp_errors);
            }
            return reported;
        }

        /**
         * @brief Logs at Debug how many outbound UDP DNS queries were rewritten for the DNS
         *        relay's listener, per family, when the count changed (always on stop). Compare it
         *        with the DNS relay's "stage counters" line (datagrams received on the listener).
         */
        void report_dns_udp_redirects(const bool final_report)
        {
            if (this->get_log_level() < log_level::debug)
                return;

            const auto v4 = dns_udp_redirected_v4_.load(std::memory_order_relaxed);
            const auto v6 = dns_udp_redirected_v6_.load(std::memory_order_relaxed);
            if (!final_report && v4 == dns_udp_redirected_reported_v4_ && v6 == dns_udp_redirected_reported_v6_)
                return;
            if (final_report && v4 == 0 && v6 == 0)
                return;

            NETLIB_LOG(log_level::debug,
                "DNS routing: UDP DNS queries redirected to the DNS relay listener so far{}: {} IPv4, {} IPv6",
                final_report ? " (final summary)" : "", v4, v6);
            dns_udp_redirected_reported_v4_ = v4;
            dns_udp_redirected_reported_v6_ = v6;
        }

        /**
        * @brief Thread procedure for deferred process resolution and packet forwarding.
        *
        * This method runs in a dedicated thread and is responsible for processing packets
        * that could not be immediately associated with a process. It waits for packets to
        * appear in the process_resolve_buffer_queue_, then attempts to resolve the process
        * information using an updated process table. Based on the result of the resolution
        * and packet inspection, packets are either sent to network adapters, sent to the
        * Microsoft TCP/IP stack, or dropped. The method ensures thread safety and efficient
        * processing by using local queues and minimizing lock contention.
        *
        * The main steps are:
        * 1. Wait for packets to be queued or for resolver_should_exit_ to be set.
        * 2. Swap the shared queue with a local queue for processing.
        * 3. Refresh the process lookup table.
        * 4. For each packet, attempt to resolve the process and determine the appropriate
        *    action (pass to adapter, revert to MSTCP, or assert on unexpected cases).
        * 5. Send processed packets to their respective destinations and clear local queues.
        *
        * The thread exits only after resolver_should_exit_ has been set (which stop()
        * does after packet_filter_->stop_filter() returns) and the shared queue has
        * fully drained, so any buffers enqueued by the packet-handler thread before
        * stop_filter() completes are still processed before the resolver thread exits.
        */
        void process_resolve_thread_proc()
        {
            // Use local (non-static) containers to avoid static initialization order issues and data races
            std::queue<netlib::ndisapi::intermediate_buffer_pool::intermediate_buffer_ptr> local_queue;
            std::vector<netlib::ndisapi::intermediate_buffer_pool::intermediate_buffer_ptr> to_adapters;
            std::vector<netlib::ndisapi::intermediate_buffer_pool::intermediate_buffer_ptr> to_mstcp;

            // Run the source-port mapper sweeps at most once per maintenance interval,
            // even under heavy resolver activity. The interval is half the TTL so an
            // entry is evicted within at most 1.5 * TTL of becoming stale, and the
            // condition variable below times out at least that often so the sweep
            // still runs when the deferred-resolve queue stays empty.
            constexpr auto maintenance_interval = tcp_mapper_entry_ttl_ / 2;

            // The wait below also bounds how late the throttled DNS and listener drop counts are
            // reported: they are not signalled through the condition variable, so wake at least
            // once per report interval.
            constexpr auto wake_interval = (std::min)(std::chrono::duration_cast<std::chrono::seconds>(maintenance_interval),
                std::chrono::duration_cast<std::chrono::seconds>(drop_log_throttle_interval_));
            auto last_sweep = std::chrono::steady_clock::now();
            auto last_drop_log = last_sweep;
            auto last_dns_block_log = last_sweep;
            auto last_dns_redirect_log = last_sweep;

            while (true)
            {
                {
                    std::unique_lock lock(process_resolve_buffer_mutex_);
                    // Timed wait so we still run periodic mapper TTL eviction when no
                    // packets are being deferred. Also wake
                    // early for maintenance-only notifications so throttled
                    // alloc-failure/drop diagnostics are not delayed until the next
                    // timeout when no packet was actually queued, but only once
                    // the throttle window has elapsed to avoid a tight spin on
                    // empty queues under sustained overload (the counters stay
                    // non-zero until the throttled log path runs and exchanges
                    // them, so waking unconditionally on non-zero counters would
                    // re-fire every iteration until the throttle elapses).
                    process_resolve_buffer_queue_cv_.wait_for(lock, wake_interval, [this, &last_drop_log] {
                        if (!process_resolve_buffer_queue_.empty() || resolver_should_exit_.load())
                            return true;

                        const auto has_pending_drop_diagnostics =
                            resolve_queue_alloc_failures_.load(std::memory_order_relaxed) != 0 ||
                            resolve_queue_dropped_packets_.load(std::memory_order_relaxed) != 0;

                        if (!has_pending_drop_diagnostics)
                            return false;

                        return std::chrono::steady_clock::now() - last_drop_log >= drop_log_throttle_interval_;
                        });

                    if (resolver_should_exit_.load() && process_resolve_buffer_queue_.empty())
                        break;

                    // Swap the contents of the shared queue with the local queue
                    std::swap(process_resolve_buffer_queue_, local_queue);
                }

                // Evict stale source-port entries whose redirected traffic never
                // completed local proxy setup. The sweep is rate-limited to
                // maintenance_interval to bound CPU cost under sustained load.
                if (const auto now = std::chrono::steady_clock::now();
                    now - last_sweep >= maintenance_interval)
                {
                    last_sweep = now;
                    {
                        std::scoped_lock lock(tcp_mapper_lock_);
                        for (auto it = tcp_mapper_.begin(); it != tcp_mapper_.end();)
                        {
                            if (now - it->second.created_at > tcp_mapper_entry_ttl_)
                            {
                                it = tcp_mapper_.erase(it);
                            }
                            else
                            {
                                ++it;
                            }
                        }
                    }

                    // Same TTL sweep for the IPv6 TCP mapper.
                    {
                        std::scoped_lock lock(tcp_mapper_v6_lock_);
                        for (auto it = tcp_mapper_v6_.begin(); it != tcp_mapper_v6_.end();)
                        {
                            if (now - it->second.created_at > tcp_mapper_entry_ttl_)
                            {
                                it = tcp_mapper_v6_.erase(it);
                            }
                            else
                            {
                                ++it;
                            }
                        }
                    }

                    // UDP authorizations remain present while SOCKS5 TCP connect and
                    // UDP ASSOCIATE are in progress so a failed attempt can be retried.
                    // Age out authorizations that never reach the commit callback.
                    {
                        std::scoped_lock lock(udp_mapper_lock_);
                        for (auto it = udp_mapper_.begin(); it != udp_mapper_.end();)
                        {
                            if (now - it->second > udp_mapper_entry_ttl_)
                            {
                                it = udp_mapper_.erase(it);
                            }
                            else
                            {
                                ++it;
                            }
                        }
                    }

                    {
                        std::scoped_lock lock(udp_mapper_v6_lock_);
                        for (auto it = udp_mapper_v6_.begin(); it != udp_mapper_v6_.end();)
                        {
                            if (now - it->second > udp_mapper_entry_ttl_)
                            {
                                it = udp_mapper_v6_.erase(it);
                            }
                            else
                            {
                                ++it;
                            }
                        }
                    }

                    // Same TTL sweep for the DNS relay's client ports.
                    {
                        std::scoped_lock lock(dns_udp_clients_lock_);
                        for (auto* clients : { &dns_udp_clients_v4_, &dns_udp_clients_v6_ })
                        {
                            for (auto it = clients->begin(); it != clients->end();)
                            {
                                if (now - it->second > udp_mapper_entry_ttl_)
                                    it = clients->erase(it);
                                else
                                    ++it;
                            }
                        }
                    }
                }

                // Report Proxy-mode DNS drops and untranslatable listener replies at the same
                // throttled rate as the queue drops so a resolver retrying against an
                // unreachable proxy cannot flood the log.
                if (const auto now = std::chrono::steady_clock::now();
                    now - last_dns_block_log >= drop_log_throttle_interval_ && report_listener_and_dns_drops())
                {
                    last_dns_block_log = now;
                }
                if (const auto now = std::chrono::steady_clock::now();
                    now - last_dns_redirect_log >= dns_redirect_log_interval_)
                {
                    report_dns_udp_redirects(false);
                    last_dns_redirect_log = now;
                }

                // Periodically surface the counts of packets dropped due to a
                // full resolve queue or buffer-pool allocation failure so
                // operators can correlate connectivity issues with resolver
                // overload / memory pressure. The emission is throttled to at
                // most once per drop_log_throttle_interval_ — between
                // emissions the cumulative counts keep accumulating in the
                // atomic counters, so no drops are lost; only the log rate is
                // bounded. Performed before the local_queue.empty() early-
                // continue so the signal is still surfaced when the queue
                // stays empty (e.g. resolver succeeds inline but allocations
                // are failing). Relaxed ordering is sufficient because the
                // counters are coarse overload indicators.
                if (const auto now = std::chrono::steady_clock::now();
                    now - last_drop_log >= drop_log_throttle_interval_)
                {
                    // Relaxed load fast-path: once the throttle interval has
                    // elapsed, avoid performing atomic RMWs (exchange) on the
                    // hot path when both counters are already zero. Only fall
                    // through to the exchange/log path when at least one
                    // counter has observed activity.
                    const auto dropped_snapshot =
                        resolve_queue_dropped_packets_.load(std::memory_order_relaxed);
                    const auto alloc_failures_snapshot =
                        resolve_queue_alloc_failures_.load(std::memory_order_relaxed);

                    if ((dropped_snapshot != 0) || (alloc_failures_snapshot != 0))
                    {
                        bool emitted = false;
                        if (dropped_snapshot != 0)
                        {
                            if (const auto dropped =
                                    resolve_queue_dropped_packets_.exchange(0, std::memory_order_relaxed);
                                dropped != 0)
                            {
                                NETLIB_LOG(log_level::warning,
                                    "Dropped {} packet(s) because process_resolve_buffer_queue_ reached capacity at {} entries.",
                                    dropped, max_resolve_queue_depth_);
                                emitted = true;
                            }
                        }
                        if (alloc_failures_snapshot != 0)
                        {
                            if (const auto alloc_failures =
                                    resolve_queue_alloc_failures_.exchange(0, std::memory_order_relaxed);
                                alloc_failures != 0)
                            {
                                NETLIB_LOG(log_level::error,
                                    "Dropped {} packet(s) because the intermediate buffer pool failed to allocate.",
                                    alloc_failures);
                                emitted = true;
                            }
                        }
                        // Only advance the throttle timestamp when something
                        // was actually logged so that the throttle interval
                        // bounds the minimum gap between *emitted* logs
                        // rather than between throttle checks.
                        if (emitted)
                        {
                            last_drop_log = now;
                        }
                    }
                    else
                    {
                        // Both counters are zero: advance the throttle
                        // timestamp so the throttle check (now() + atomic
                        // loads) only runs at most once per
                        // drop_log_throttle_interval_, instead of on every
                        // resolver loop iteration once the interval has
                        // elapsed. A subsequent counter increment is still
                        // surfaced within at most one drop_log_throttle_interval_.
                        last_drop_log = now;
                    }
                }

                // Nothing else to do on a maintenance-only wakeup (timer fired with
                // an empty queue) — skip process-lookup refresh until there is
                // real packet work.
                if (local_queue.empty())
                {
                    continue;
                }

                // Actualize process lookup before processing
                process_lookup_v4_.actualize(true, true);
                process_lookup_v6_.actualize(true, true);

                while (!local_queue.empty())
                {
                    auto buffer_ptr = std::move(local_queue.front());
                    local_queue.pop();

                    auto* const ethernet_header = reinterpret_cast<ether_header_ptr>(buffer_ptr->m_IBuffer);

                    // Dispatch on EtherType first: IPv6 packets carry an IPv6
                    // header (with optional extension headers) rather than an
                    // iphdr, so reading iphdr::ip_p for them would misparse.
                    if (const auto ether_type = ntohs(ethernet_header->h_proto);
                        ether_type == ETH_P_IPV6)
                    {
                        const auto* const ip_header =
                            reinterpret_cast<ipv6hdr_ptr>(ethernet_header + 1);
                        const auto [transport_header, protocol] =
                            net::ipv6_helper::find_transport_header(
                                ip_header, buffer_ptr->m_Length - ETHER_HEADER_LENGTH);

                        if (transport_header == nullptr)
                        {
                            // Non-initial fragment or malformed/unsupported chain:
                            // nothing actionable was deferred, so pass it through.
                            to_adapters.push_back(std::move(buffer_ptr));
                            continue;
                        }

                        if (protocol == IPPROTO_UDP)
                        {
                            if (const auto result = process_udp_packet_v6(*buffer_ptr, true);
                                result && result->action == packet_filter::packet_action::action_type::pass)
                            {
                                to_adapters.push_back(std::move(buffer_ptr));
                            }
                            else if (result && result->action == packet_filter::packet_action::action_type::revert)
                            {
                                to_mstcp.push_back(std::move(buffer_ptr));
                            }
                            else if (result && result->action == packet_filter::packet_action::action_type::drop)
                            {
                                // Drop is a valid deferred result when a matched
                                // proxy intentionally blocks this address family.
                            }
                            else
                            {
                                // Invariant: a postponed packet always yields a result. If a
                                // future change ever breaks it, fail safe by passing the packet
                                // through rather than silently dropping it in a release build.
                                assert(false && "process_udp_packet_v6 should always return a result for postponed packets");
                                to_adapters.push_back(std::move(buffer_ptr));
                            }
                        }
                        else if (protocol == IPPROTO_TCP)
                        {
                            if (const auto result = process_tcp_packet_v6(*buffer_ptr, true);
                                result && result->action == packet_filter::packet_action::action_type::pass)
                            {
                                to_adapters.push_back(std::move(buffer_ptr));
                            }
                            else if (result && result->action == packet_filter::packet_action::action_type::revert)
                            {
                                to_mstcp.push_back(std::move(buffer_ptr));
                            }
                            else if (result && result->action == packet_filter::packet_action::action_type::drop)
                            {
                                // Drop is a valid deferred result when a matched
                                // proxy intentionally blocks this address family.
                            }
                            else
                            {
                                // Fail safe (see above): pass through instead of dropping.
                                assert(false && "process_tcp_packet_v6 should always return a result for postponed packets");
                                to_adapters.push_back(std::move(buffer_ptr));
                            }
                        }
                        else
                        {
                            // Unexpected (only TCP/UDP are queued): pass through, don't drop.
                            assert(false && "Only TCP/UDP packets should be queued for deferred processing");
                            to_adapters.push_back(std::move(buffer_ptr));
                        }

                        continue;
                    }

                    if (const auto* const ip_header = reinterpret_cast<iphdr_ptr>(ethernet_header + 1);
                        ip_header->ip_p == IPPROTO_UDP)
                    {
                        if (const auto result = process_udp_packet(*buffer_ptr, true);
                            result && result->action == packet_filter::packet_action::action_type::pass)
                        {
                            to_adapters.push_back(std::move(buffer_ptr));
                        }
                        else if (result && result->action == packet_filter::packet_action::action_type::revert)
                        {
                            to_mstcp.push_back(std::move(buffer_ptr));
                        }
                        else if (result && result->action == packet_filter::packet_action::action_type::drop)
                        {
                            // Drop is a valid deferred result when a matched
                            // proxy intentionally blocks this address family.
                        }
                        else
                        {
                            // Should always have a result for postponed packets; if not,
                            // fail safe by passing it through rather than dropping it.
                            assert(false && "process_udp_packet should always return a result for postponed packets");
                            to_adapters.push_back(std::move(buffer_ptr));
                        }
                    }
                    else if (ip_header->ip_p == IPPROTO_TCP)
                    {
                        if (const auto result = process_tcp_packet(*buffer_ptr, true);
                            result && result->action == packet_filter::packet_action::action_type::pass)
                        {
                            to_adapters.push_back(std::move(buffer_ptr));
                        }
                        else if (result && result->action == packet_filter::packet_action::action_type::revert)
                        {
                            to_mstcp.push_back(std::move(buffer_ptr));
                        }
                        else if (result && result->action == packet_filter::packet_action::action_type::drop)
                        {
                            // Drop is a valid deferred result when a matched
                            // proxy intentionally blocks this address family.
                        }
                        else
                        {
                            // Should always have a result for postponed packets; if not,
                            // fail safe by passing it through rather than dropping it.
                            assert(false && "process_tcp_packet should always return a result for postponed packets");
                            to_adapters.push_back(std::move(buffer_ptr));
                        }
                    }
                    else
                    {
                        // Only TCP/UDP packets should be queued for deferred processing;
                        // pass anything unexpected through rather than dropping it.
                        assert(false && "Only TCP/UDP packets should be queued for deferred processing");
                        to_adapters.push_back(std::move(buffer_ptr));
                    }
                }

                if (!to_adapters.empty())
                {
                    send_packets_to_adapters(to_adapters);
                    to_adapters.clear();
                }

                if (!to_mstcp.empty())
                {
                    send_packets_to_mstcp(to_mstcp);
                    to_mstcp.clear();
                }
            }
        }

        /**
         * @brief Callback function that is called when the IP interface changes.
         *
         * This function is triggered by changes in the network configuration and
         * updates the network configuration accordingly.
         *
         * @param row Pointer to the MIB_IPINTERFACE_ROW structure that contains
         *            information about the IP interface that changed.
         * @param notification_type The type of notification that triggered the callback.
         */
        void ip_interface_changed_callback([[maybe_unused]] PMIB_IPINTERFACE_ROW row, [[maybe_unused]] MIB_NOTIFICATION_TYPE notification_type)
        {
            NETLIB_LOG(log_level::debug, "Network configuration has changed.");
            update_network_configuration();
        }

        /**
         * @brief Updates the network configuration by filtering or unfiltering network adapters.
         *
         * This function retrieves the list of network adapters and external network connections,
         * determines which adapters need to be filtered, and applies the appropriate filters.
         */
        void update_network_configuration()
        {
            const auto ndis_adapters = packet_filter_->get_interface_list();
            bool enumeration_succeeded = false;
            const auto configured_interfaces =
                iphelper::network_adapter_info::get_external_network_connections(&enumeration_succeeded);

            // Fail SAFE, not open. An empty result is ambiguous: it can mean "no external
            // adapters" OR that enumeration failed (transient API/allocation error, e.g. under
            // memory pressure during a network-change storm). If we cannot trust the list, do
            // NOT rebuild the filter set from it: an empty set would unfilter every interface
            // and send all matched applications' traffic direct, bypassing the proxy. Keep the
            // current filter state and let the next change notification retry.
            if (!enumeration_succeeded)
            {
                NETLIB_LOG(log_level::warning,
                    "update_network_configuration: network adapter enumeration failed; "
                    "preserving current filter state to avoid a proxy-bypass.");
                return;
            }

            std::unordered_set<std::string> adapters_to_filter;

            for (const auto& adapter : configured_interfaces)
            {
                if (adapter.get_if_type() != IF_TYPE_PPP)
                {
                    if (const auto it = std::ranges::find_if(ndis_adapters,
                        [&adapter](const auto& ndis_adapter)
                        {
                            return ndis_adapter.get_internal_name().find(adapter.get_adapter_name()) != std::string::npos;
                        }); it != ndis_adapters.end())
                    {
                        adapters_to_filter.insert(it->get_internal_name());
                    }
                }
                else
                {
                    if (const auto it = std::ranges::find_if(ndis_adapters,
                        [&adapter](const auto& ndis_adapter)
                        {
                            if (const auto wan_info = ndis_adapter.get_ras_links(); wan_info)
                            {
                                return std::any_of(wan_info->begin(), wan_info->end(),
                                    [&adapter](const auto& ras_link)
                                    {
                                        return adapter.has_address(ras_link.ip_address);
                                    });
                            }
                            return false;
                        }); it != ndis_adapters.end())
                    {
                        adapters_to_filter.insert(it->get_internal_name());
                    }
                }
            }

            // Serialize compare -> reprogram driver -> store as ONE atomic critical section.
            // This function is reentrant: it runs from start() and from the NotifyIpInterfaceChange
            // system-thread callback. Splitting the "did it change?" check from the driver
            // reprogramming and the stored-set update lets two concurrent runs both pass the check,
            // both drive filter/unfilter, and race their stores -- leaving adapters_to_filter_ out
            // of sync with the actual NDIS filter state. Hold the exclusive lock across the whole
            // decision so the stored set always reflects the last programming applied to the driver.
            std::unique_lock lock(adapters_to_filter_lock_);

            if (adapters_to_filter_ == adapters_to_filter)
                return;

            for (const auto& adapter : ndis_adapters)
            {
                if (const auto& internal_name = adapter.get_internal_name(); adapters_to_filter.contains(internal_name))
                {
                    packet_filter_->filter_network_adapter(internal_name);
                    NETLIB_LOG(log_level::debug, "Filtering network interface: {}", adapter.get_friendly_name());
                }
                else
                {
                    packet_filter_->unfilter_network_adapter(internal_name);
                    NETLIB_LOG(log_level::debug, "Unfiltering network interface: {}", adapter.get_friendly_name());
                }
            }

            adapters_to_filter_ = std::move(adapters_to_filter);
        }
        
        /**
        * @brief Builds and adds IPv4 pass-through filters for common local network ranges.
        *
        * The function generates inbound and outbound filters that allow traffic
        * for a predefined set of local and special-purpose IPv4 subnets and adds
        * them to the static filters list.
        *
        * Bypassed ranges:
        * - 10.0.0.0/8      (Private Class A)
        * - 172.16.0.0/12   (Private Class B)
        * - 192.168.0.0/16  (Private Class C)
        * - 224.0.0.0/4     (Multicast)
        * - 169.254.0.0/16  (Link-local / APIPA)
        */
        void add_lan_passover_filters_v4()
        {
            // List of local IPv4 address ranges (address + subnet mask)
            static constexpr std::array<std::pair<const char*, const char*>, 5> local_ranges{ {
                {"10.0.0.0",    "255.0.0.0"},      // 10.0.0.0/8 - Private Class A
                {"172.16.0.0",  "255.240.0.0"},    // 172.16.0.0/12 - Private Class B
                {"192.168.0.0", "255.255.0.0"},    // 192.168.0.0/16 - Private Class C
                {"224.0.0.0",   "240.0.0.0"},      // 224.0.0.0/4 - Multicast (224.0.0.0 - 239.255.255.255)
                {"169.254.0.0", "255.255.0.0"}     // 169.254.0.0/16 - Link-local (APIPA)
            } };

            // Helper to construct an IPv4 subnet object from string literals
            const auto to_subnet = [](const char* address, const char* mask) {
                return net::ip_subnet{
                    net::ip_address_v4{address},
                    net::ip_address_v4{mask}
                };
                };

            for (const auto& [address, mask] : local_ranges) {
                const auto subnet = to_subnet(address, mask);

                // Allow inbound traffic originating from the local subnet
                ndisapi::filter<net::ip_address_v4> in_filter;
                in_filter
                    .set_direction(ndisapi::direction_t::in)
                    .set_action(ndisapi::action_t::pass)
                    .set_source_address(subnet);
                static_filters_.add_filter_front(in_filter);

                // Allow outbound traffic destined to the local subnet
                ndisapi::filter<net::ip_address_v4> out_filter;
                out_filter
                    .set_direction(ndisapi::direction_t::out)
                    .set_action(ndisapi::action_t::pass)
                    .set_dest_address(subnet);
                static_filters_.add_filter_front(out_filter);
            }

            NETLIB_LOG(log_level::info, "LAN bypass enabled - local network traffic will not be proxied");
        }

        /**
        * @brief Builds and adds IPv6 pass-through filters for common local network ranges.
        *
        * IPv6 counterpart of add_lan_passover_filters_v4(). Because IPv6 destinations
        * are now proxied, LAN bypass must also exempt the IPv6 local/special-purpose
        * ranges; otherwise a matched application's link-local / ULA / multicast IPv6
        * traffic would be redirected to the SOCKS5 proxy (which generally cannot reach
        * those scopes) even with bypassLan enabled.
        *
        * Bypassed ranges:
        * - fe80::/10  (Link-local unicast)
        * - fc00::/7   (Unique local addresses, ULA)
        * - ff00::/8   (Multicast)
        */
        void add_lan_passover_filters_v6()
        {
            // Local / special-purpose IPv6 ranges, in CIDR notation. Because the IPv6
            // redirect also captures IPv4-mapped destinations (::ffff:a.b.c.d) that a
            // dual-stack app opens to a v4 LAN host, the IPv4 private/link-local/multicast
            // ranges are also exempted in their v4-mapped form so bypassLan covers them.
            static constexpr std::array<const char*, 10> local_ranges{ {
                "::1/128",                  // Loopback
                "fe80::/10",                // Link-local unicast
                "fc00::/7",                 // Unique local addresses (ULA)
                "ff00::/8",                 // Multicast
                "::ffff:10.0.0.0/104",      // IPv4-mapped 10.0.0.0/8 (private)
                "::ffff:172.16.0.0/108",    // IPv4-mapped 172.16.0.0/12 (private)
                "::ffff:192.168.0.0/112",   // IPv4-mapped 192.168.0.0/16 (private)
                "::ffff:169.254.0.0/112",   // IPv4-mapped 169.254.0.0/16 (link-local)
                "::ffff:127.0.0.0/104",     // IPv4-mapped loopback
                "::ffff:224.0.0.0/100"      // IPv4-mapped 224.0.0.0/4 (multicast)
            } };

            for (const auto* const cidr : local_ranges)
            {
                const auto subnet = net::ip_subnet<net::ip_address_v6>::from_cidr(cidr);
                if (!subnet)
                {
                    // The ranges above are compile-time constants, so this should
                    // never trigger; guard defensively rather than dereference a
                    // nullopt if one is ever mistyped.
                    NETLIB_LOG(log_level::warning, "Failed to parse IPv6 LAN bypass range '{}'; skipping.", cidr);
                    continue;
                }

                // Allow inbound traffic originating from the local subnet
                ndisapi::filter<net::ip_address_v6> in_filter;
                in_filter
                    .set_direction(ndisapi::direction_t::in)
                    .set_action(ndisapi::action_t::pass)
                    .set_source_address(subnet.value());
                static_filters_.add_filter_front(in_filter);

                // Allow outbound traffic destined to the local subnet
                ndisapi::filter<net::ip_address_v6> out_filter;
                out_filter
                    .set_direction(ndisapi::direction_t::out)
                    .set_action(ndisapi::action_t::pass)
                    .set_dest_address(subnet.value());
                static_filters_.add_filter_front(out_filter);
            }

            NETLIB_LOG(log_level::info, "IPv6 LAN bypass enabled - local IPv6 network traffic will not be proxied");
        }
    };
}
