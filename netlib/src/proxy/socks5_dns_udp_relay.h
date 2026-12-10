#pragma once

// The DNS proxy's UDP path: one SOCKS5 control connection and one UDP ASSOCIATE relay shared by
// every UDP DNS query of one address family.
//
// The router redirects each UDP DNS query to this relay's local listener with a SOCKS5 UDP
// header already prepended (socks5_udp_local_redirect.h), naming the server to ask: the server
// the application queried, or the DNS server override. The relay replaces the query's message ID
// with a unique random relay ID and sends it through the shared association. The answer carrying
// that relay ID and the query's question is returned to the client socket with its original ID
// and a SOCKS5 header naming the server the client queried, so the redirect presents it as an
// answer from that server. The per-datagram logic is in dns_udp_multiplexer.h
// (dns_relay_session), where it is unit tested; this file does the I/O.
//
// The association is opened on the first query and reopened, with backoff, after its control
// connection closes, its relay socket fails, or it stops answering. While none is open, queries
// that cannot wait are dropped: DNS is never sent directly in Proxy mode.
//
// DNS traffic is light, so the relay uses blocking sockets on three threads instead of the I/O
// completion port: the listener, the reader of the current relay socket, and maintenance (opens
// associations, expires queries, checks health). Socket receives have short timeouts so every
// thread notices stop() and a retired association; sockets are closed only after the threads
// using them have been joined. stop() also interrupts an association being opened.

#include <condition_variable>
#include <deque>
#include <random>
#include <thread>

#include "dns_udp_multiplexer.h"
#include "udp_control_channel_policy.h"
#include "socks5_udp_association.h"

namespace proxy
{
    template <typename AddressT>
    class socks5_dns_udp_relay : public netlib::log::logger<socks5_dns_udp_relay<AddressT>>  // NOLINT(clang-diagnostic-padded)
    {
    public:
        using log_level = netlib::log::log_level;
        using logger = netlib::log::logger<socks5_dns_udp_relay>;
        using address_type_t = AddressT;
        using endpoint_t = net::ip_endpoint<AddressT>;
        using negotiate_context_t = socks5_negotiate_context<AddressT>;

        /// Whether the router recently redirected a UDP DNS query from this local source port.
        using authorize_client_t = bool(uint16_t);

        /// Observes each UDP relay endpoint the SOCKS5 server returns, before anything is sent to it.
        using relay_endpoint_observed_t = void(const endpoint_t&);

        /// Queries in flight are forgotten after this long; Windows gives up on a query sooner.
        static constexpr std::chrono::seconds query_ttl{ 10 };

        /// Bound on queries in flight through one association.
        static constexpr std::size_t max_queries_in_flight = 4096;

        /// Bound on queries held while an association is being opened.
        static constexpr std::size_t max_waiting_queries = 64;

        /// A query held longer than this while an association is opened is dropped instead of
        /// being sent late; Windows retransmits a query after about a second.
        static constexpr std::chrono::milliseconds max_wait{ 3000 };

        /// Unanswered queries (sent after the last datagram from the relay) that retire an association.
        static constexpr std::size_t unanswered_limit = 3;

        /// An association younger than this is not retired for unanswered queries, and closing
        /// sooner than this counts as a failed open for the backoff.
        static constexpr std::chrono::seconds minimum_association_age{ 30 };

        /**
         * @param upstream SOCKS5 server (for the IPv6 instance, an IPv4-mapped address reaches an
         *        IPv4 server).
         * @param credentials Optional SOCKS5 username/password.
         * @param upstream_options Transport and TLS settings for the control connection.
         * @param server_override The DNS server override for this family, if configured: the
         *        only destination a query may then name (dns_relay_destination_allowed()).
         * @param authorize_client Required. The relay refuses datagrams from any other source port,
         *        so its listener cannot be used to send arbitrary UDP through the proxy.
         * @param relay_endpoint_observed Optional; see relay_endpoint_observed_t.
         */
        socks5_dns_udp_relay(const endpoint_t& upstream,
            std::optional<std::pair<std::string, std::string>> credentials,
            socks5_upstream_options upstream_options,
            std::optional<endpoint_t> server_override,
            std::function<authorize_client_t> authorize_client,
            std::function<relay_endpoint_observed_t> relay_endpoint_observed = {},
            const log_level log_level = log_level::error,
            std::shared_ptr<std::ostream> log_stream = nullptr)
            : logger(log_level, std::move(log_stream)),
            upstream_(upstream),
            credentials_(std::move(credentials)),
            upstream_options_(std::move(upstream_options)),
            server_override_(std::move(server_override)),
            authorize_client_(std::move(authorize_client)),
            relay_endpoint_observed_(std::move(relay_endpoint_observed)),
            association_client_(log_level, logger::log_stream_)
        {
        }

        ~socks5_dns_udp_relay()
        {
            stop();
        }

        socks5_dns_udp_relay(const socks5_dns_udp_relay&) = delete;
        socks5_dns_udp_relay(socks5_dns_udp_relay&&) = delete;
        socks5_dns_udp_relay& operator=(const socks5_dns_udp_relay&) = delete;
        socks5_dns_udp_relay& operator=(socks5_dns_udp_relay&&) = delete;

        /// Local listener port the router redirects UDP DNS queries to (0 until started).
        [[nodiscard]] uint16_t listener_port() const noexcept { return listener_port_; }

        /**
         * @brief Creates the listener and starts the threads. No association is opened until the
         *        first query arrives.
         * @return false if the listener socket or a thread could not be created.
         */
        bool start()
        {
            if (running_)
                return true;

            if (!create_listener_socket())
                return false;

            stopping_.store(false, std::memory_order_release);
            try
            {
                listener_thread_ = std::thread(&socks5_dns_udp_relay::listener_loop, this);
                maintenance_thread_ = std::thread(&socks5_dns_udp_relay::maintenance_loop, this);
            }
            catch (const std::exception& e)
            {
                NETLIB_ERROR("DNS relay: failed to start its threads: {}", e.what());
                stopping_.store(true, std::memory_order_release);
                if (listener_thread_.joinable())
                    listener_thread_.join();
                closesocket(listener_socket_);
                listener_socket_ = INVALID_SOCKET;
                return false;
            }

            running_ = true;
            NETLIB_INFO("DNS relay: listening on UDP port {} for {} DNS queries via SOCKS5 server {}",
                listener_port_, address_type_t::af_type == AF_INET ? "IPv4" : "IPv6", upstream_.to_string());
            return true;
        }

        /// Stops the threads, closes the association and the listener. Idempotent.
        void stop()
        {
            if (!running_)
                return;

            stopping_.store(true, std::memory_order_release);

            // Interrupt an association being opened: the connect wait polls stopping_, and a
            // connected control socket is shut down so a blocked negotiation returns at once.
            {
                std::scoped_lock lock(handshake_lock_);
                if (handshake_socket_ != INVALID_SOCKET)
                    shutdown(handshake_socket_, SD_BOTH);
            }
            {
                std::scoped_lock lock(lock_);
                maintenance_cv_.notify_all();
            }

            if (listener_thread_.joinable())
                listener_thread_.join();
            if (maintenance_thread_.joinable())
                maintenance_thread_.join();

            std::unique_ptr<association> current;
            {
                std::scoped_lock lock(lock_);
                current = std::move(association_);
                dropped_unavailable_ += waiting_.drop_all();
                session_.clear();
            }
            close_association(std::move(current));

            closesocket(listener_socket_);
            listener_socket_ = INVALID_SOCKET;
            running_ = false;

            const auto now = std::chrono::steady_clock::now();
            report_drops(now, true);
            report_stages(dns_stage_report_reason::stopped, now);
        }

    private:
        /// Client socket identity: the listener's sender (the queried server and the client
        /// port), plus the IPv6 scope so an answer to a link-local server can be sent back.
        struct client_t
        {
            endpoint_t endpoint;
            uint32_t scope_id{};

            bool operator==(const client_t& rhs) const noexcept
            {
                return endpoint == rhs.endpoint && scope_id == rhs.scope_id;
            }
        };

        struct client_hash
        {
            std::size_t operator()(const client_t& client) const noexcept
            {
                return std::hash<endpoint_t>{}(client.endpoint) ^ static_cast<std::size_t>(client.scope_id);
            }
        };

        /// One SOCKS5 control connection with its UDP relay socket and reader thread.
        struct association
        {
            SOCKET control{ INVALID_SOCKET };
            SOCKET relay{ INVALID_SOCKET };
            std::thread reader;
            std::atomic_bool retiring{ false };
            std::atomic_bool failed{ false };
            /// FIN/grace bookkeeping of the control connection (udp_control_channel_policy.h), used
            /// under lock_.
            control_channel_state control_state;
        };

        struct waiting_query
        {
            client_t client;
            std::vector<uint8_t> datagram;
        };

        static constexpr uint8_t own_address_type = address_type_t::af_type == AF_INET ? 1 : 4;
        static constexpr std::size_t own_address_size = address_type_t::af_type == AF_INET ? 4 : 16;
        static constexpr DWORD receive_timeout_ms = 500;
        static constexpr std::size_t max_datagram_size = 65535;
        static constexpr std::chrono::seconds report_interval{ 30 };

        // --- Configuration -------------------------------------------------------------------

        endpoint_t upstream_;
        std::optional<std::pair<std::string, std::string>> credentials_;
        socks5_upstream_options upstream_options_;
        std::optional<endpoint_t> server_override_;
        std::function<authorize_client_t> authorize_client_;
        std::function<relay_endpoint_observed_t> relay_endpoint_observed_;
        socks5_udp_association_client<address_type_t> association_client_;

        // --- State (lock_ protects everything below except the atomics and the listener) -----

        std::mutex lock_;
        std::condition_variable maintenance_cv_;
        std::unique_ptr<association> association_;
        dns_waiting_queue<waiting_query> waiting_{ max_waiting_queries, max_wait };
        dns_relay_session<client_t, client_hash> session_{ query_ttl, max_queries_in_flight, unanswered_limit,
            minimum_association_age };
        std::random_device random_;

        /// Control socket of an association being opened, so stop() can interrupt it.
        std::mutex handshake_lock_;
        SOCKET handshake_socket_{ INVALID_SOCKET };

        SOCKET listener_socket_{ INVALID_SOCKET };
        uint16_t listener_port_{ 0 };
        bool running_{ false };
        std::atomic_bool stopping_{ true };
        std::thread listener_thread_;
        std::thread maintenance_thread_;

        // --- Statistics, reported by the maintenance thread at a throttled rate ---------------

        std::atomic<uint64_t> dropped_unauthorized_{ 0 };
        std::atomic<uint64_t> dropped_refused_{ 0 };
        std::atomic<uint64_t> dropped_malformed_{ 0 };
        std::atomic<uint64_t> dropped_unavailable_{ 0 };
        std::atomic<uint64_t> dropped_unmatched_answers_{ 0 };
        std::atomic<uint64_t> dropped_send_failures_{ 0 };
        uint64_t reported_drops_{ 0 };
        std::chrono::steady_clock::time_point last_report_{};

        // --- Per-stage counters (Debug), see dns_relay_stage_snapshot -------------------------

        std::atomic<uint64_t> stage_listener_received_{ 0 };
        std::atomic<uint64_t> stage_listener_receive_errors_{ 0 };
        std::atomic<uint64_t> stage_relay_sends_ok_{ 0 };
        std::atomic<uint64_t> stage_relay_send_failures_{ 0 };
        std::atomic<int> stage_last_relay_send_error_{ 0 };
        std::atomic<uint64_t> stage_relay_datagrams_received_{ 0 };
        std::atomic<uint64_t> stage_relay_datagrams_discarded_{ 0 };
        std::atomic<uint64_t> stage_answers_unmatched_{ 0 };
        std::atomic<uint64_t> stage_answers_delivered_{ 0 };
        std::atomic<uint64_t> stage_answer_delivery_failures_{ 0 };
        dns_stage_report_schedule<> stage_report_schedule_{ report_interval };

        // --- Helpers --------------------------------------------------------------------------

        uint16_t random_id()
        {
            return static_cast<uint16_t>(std::uniform_int_distribution<unsigned>{ 0, 0xFFFF }(random_));
        }

        static void set_receive_timeout(const SOCKET socket) noexcept
        {
            const DWORD timeout = receive_timeout_ms;
            setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        }

        static void disable_connection_reset(const SOCKET socket) noexcept
        {
            BOOL new_behavior = FALSE;
            DWORD bytes_returned = 0;
            WSAIoctl(socket, SIO_UDP_CONNRESET, &new_behavior, sizeof(new_behavior),
                nullptr, 0, &bytes_returned, nullptr, nullptr);
        }

        /// Keepalive on the control connection (first probe after 60 s idle, then every 10 s),
        /// so a silently dropped connection (NAT timeout, server crash) is detected and the
        /// association reopened. SIO_KEEPALIVE_VALS (<mstcpip.h>) works on every supported
        /// Windows version.
        void enable_keepalive(const SOCKET socket) const noexcept
        {
            tcp_keepalive values{};
            values.onoff = 1;
            values.keepalivetime = 60 * 1000;
            values.keepaliveinterval = 10 * 1000;

            DWORD bytes_returned = 0;
            if (WSAIoctl(socket, SIO_KEEPALIVE_VALS, &values, sizeof(values), nullptr, 0, &bytes_returned,
                nullptr, nullptr) == SOCKET_ERROR)
            {
                NETLIB_DEBUG("DNS relay: failed to set keepalive on the SOCKS5 control connection: {}",
                    WSAGetLastError());
            }
        }

        /// Socket errors after which a UDP socket keeps working (ICMP-induced or oversized datagrams).
        [[nodiscard]] static bool transient_udp_error(const int error) noexcept
        {
            return error == WSAETIMEDOUT || error == WSAECONNRESET || error == WSAENETRESET ||
                error == WSAEMSGSIZE || error == WSAEINTR;
        }

        [[nodiscard]] static std::optional<client_t> client_from(const SOCKADDR_STORAGE& sender) noexcept
        {
            if constexpr (address_type_t::af_type == AF_INET)
            {
                if (sender.ss_family != AF_INET)
                    return std::nullopt;
                const auto* address = reinterpret_cast<const sockaddr_in*>(&sender);
                return client_t{ endpoint_t{ address_type_t{ address->sin_addr }, ntohs(address->sin_port) }, 0 };
            }
            else
            {
                if (sender.ss_family != AF_INET6)
                    return std::nullopt;
                const auto* address = reinterpret_cast<const sockaddr_in6*>(&sender);
                return client_t{ endpoint_t{ address_type_t{ address->sin6_addr }, ntohs(address->sin6_port) },
                    address->sin6_scope_id };
            }
        }

        [[nodiscard]] static std::pair<SOCKADDR_STORAGE, int> sockaddr_from(const client_t& client) noexcept
        {
            SOCKADDR_STORAGE storage{};
            if constexpr (address_type_t::af_type == AF_INET)
            {
                auto* address = reinterpret_cast<sockaddr_in*>(&storage);
                address->sin_family = AF_INET;
                address->sin_addr = client.endpoint.ip;
                address->sin_port = htons(client.endpoint.port);
                return { storage, static_cast<int>(sizeof(sockaddr_in)) };
            }
            else
            {
                auto* address = reinterpret_cast<sockaddr_in6*>(&storage);
                address->sin6_family = AF_INET6;
                address->sin6_addr = client.endpoint.ip;
                address->sin6_port = htons(client.endpoint.port);
                address->sin6_scope_id = client.scope_id;
                return { storage, static_cast<int>(sizeof(sockaddr_in6)) };
            }
        }

        bool create_listener_socket()
        {
            // SO_RCVTIMEO only takes effect on sockets created with WSA_FLAG_OVERLAPPED.
            listener_socket_ = WSASocket(address_type_t::af_type, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                WSA_FLAG_OVERLAPPED);
            if (listener_socket_ == INVALID_SOCKET)
            {
                NETLIB_ERROR("DNS relay: failed to create the listener socket: {}", WSAGetLastError());
                return false;
            }

            disable_connection_reset(listener_socket_);
            set_receive_timeout(listener_socket_);

            SOCKADDR_STORAGE local{};
            int local_size;
            if constexpr (address_type_t::af_type == AF_INET)
            {
                auto* address = reinterpret_cast<sockaddr_in*>(&local);
                address->sin_family = AF_INET;
                address->sin_addr.s_addr = htonl(INADDR_ANY);
                local_size = static_cast<int>(sizeof(sockaddr_in));
            }
            else
            {
                auto* address = reinterpret_cast<sockaddr_in6*>(&local);
                address->sin6_family = AF_INET6;
                address->sin6_addr = in6addr_any;
                local_size = static_cast<int>(sizeof(sockaddr_in6));
            }

            if (bind(listener_socket_, reinterpret_cast<sockaddr*>(&local), local_size) == SOCKET_ERROR ||
                getsockname(listener_socket_, reinterpret_cast<sockaddr*>(&local), &local_size) == SOCKET_ERROR)
            {
                NETLIB_ERROR("DNS relay: failed to bind the listener socket: {}", WSAGetLastError());
                closesocket(listener_socket_);
                listener_socket_ = INVALID_SOCKET;
                return false;
            }

            listener_port_ = address_type_t::af_type == AF_INET
                ? ntohs(reinterpret_cast<sockaddr_in*>(&local)->sin_port)
                : ntohs(reinterpret_cast<sockaddr_in6*>(&local)->sin6_port);
            return true;
        }

        /// Sends one query through the open association. Caller holds lock_.
        void send_query_locked(const client_t& client, std::vector<uint8_t>& datagram)
        {
            switch (session_.prepare_query(client, datagram.data(), datagram.size(), own_address_type,
                std::chrono::steady_clock::now(), [this] { return random_id(); }))
            {
            case dns_relay_query::send:
                break;
            case dns_relay_query::malformed:
                ++dropped_malformed_;
                return;
            case dns_relay_query::no_id:
                ++dropped_unavailable_;
                return;
            }

            if (send(association_->relay, reinterpret_cast<const char*>(datagram.data()),
                static_cast<int>(datagram.size()), 0) != SOCKET_ERROR)
            {
                stage_relay_sends_ok_.fetch_add(1, std::memory_order_relaxed);
                session_.on_query_sent(std::chrono::steady_clock::now());
            }
            else
            {
                ++dropped_send_failures_;
                ++stage_relay_send_failures_;
                const auto error = WSAGetLastError();
                stage_last_relay_send_error_.store(error, std::memory_order_relaxed);
                if (!transient_udp_error(error))
                {
                    association_->failed.store(true, std::memory_order_release);
                    maintenance_cv_.notify_all();
                }
            }
        }

        // --- Threads ----------------------------------------------------------------------------

        void listener_loop()
        {
            std::vector<uint8_t> buffer(max_datagram_size);

            while (!stopping_.load(std::memory_order_acquire))
            {
                SOCKADDR_STORAGE sender{};
                int sender_size = static_cast<int>(sizeof(sender));
                const auto received = recvfrom(listener_socket_, reinterpret_cast<char*>(buffer.data()),
                    static_cast<int>(buffer.size()), 0, reinterpret_cast<sockaddr*>(&sender), &sender_size);
                if (received == SOCKET_ERROR)
                {
                    // A timeout lets the loop check stopping_. Back off on a persistent error
                    // instead of spinning.
                    if (const auto error = WSAGetLastError(); !transient_udp_error(error))
                    {
                        ++stage_listener_receive_errors_;
                        std::this_thread::sleep_for(std::chrono::milliseconds{ 100 });
                    }
                    else if (error != WSAETIMEDOUT)
                    {
                        // WSAEMSGSIZE (datagram too large, discarded), WSAEINTR, or an ICMP error reported
                        // as WSAECONNRESET/WSAENETRESET on a previous send.
                        ++stage_listener_receive_errors_;
                    }
                    continue;
                }
                if (received <= 0)
                    continue;

                ++stage_listener_received_;

                try
                {
                    handle_listener_datagram(buffer, static_cast<std::size_t>(received), sender);
                }
                catch (const std::exception& e)
                {
                    ++dropped_unavailable_;
                    NETLIB_DEBUG("DNS relay: dropped a query: {}", e.what());
                }
            }
        }

        void handle_listener_datagram(const std::vector<uint8_t>& buffer, const std::size_t size,
            const SOCKADDR_STORAGE& sender)
        {
            const auto client = client_from(sender);
            if (!client || client->endpoint.port == 0 || !authorize_client_ ||
                !authorize_client_(client->endpoint.port))
            {
                ++dropped_unauthorized_;
                return;
            }

            // The redirect's SOCKS5 header (of the listener's family) and a DNS header.
            const auto header = parse_socks5_udp_datagram(buffer.data(), size);
            if (!header || header->address_type != own_address_type || header->data_size < dns_header_size)
            {
                ++dropped_malformed_;
                return;
            }

            const auto* override_address = server_override_
                ? reinterpret_cast<const uint8_t*>(&server_override_->ip)
                : nullptr;
            if (!dns_relay_destination_allowed(*header,
                reinterpret_cast<const uint8_t*>(&client->endpoint.ip), own_address_size,
                override_address, own_address_size, server_override_ ? server_override_->port : 0))
            {
                ++dropped_refused_;
                return;
            }

            std::vector<uint8_t> datagram(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(size));

            std::scoped_lock lock(lock_);
            if (association_ && !association_->failed.load(std::memory_order_acquire))
            {
                send_query_locked(*client, datagram);
                return;
            }

            // No usable association: hold the query while one is opened, unless opening is
            // backing off after a failure or too many queries are already waiting.
            const auto now = std::chrono::steady_clock::now();
            if (!session_.may_open(now) || !waiting_.push(waiting_query{ *client, std::move(datagram) }, now))
            {
                ++dropped_unavailable_;
                return;
            }

            maintenance_cv_.notify_all();
        }

        void reader_loop(association* const owner)
        {
            std::vector<uint8_t> buffer(max_datagram_size);
            std::vector<uint8_t> answer(max_datagram_size + 32);

            while (!stopping_.load(std::memory_order_acquire) && !owner->retiring.load(std::memory_order_acquire))
            {
                const auto received = recv(owner->relay, reinterpret_cast<char*>(buffer.data()),
                    static_cast<int>(buffer.size()), 0);
                if (received == SOCKET_ERROR)
                {
                    const auto error = WSAGetLastError();
                    if (error == WSAEMSGSIZE)
                        ++stage_relay_datagrams_discarded_;
                    if (transient_udp_error(error))
                        continue;
                    owner->failed.store(true, std::memory_order_release);
                    {
                        std::scoped_lock lock(lock_);
                        maintenance_cv_.notify_all();
                    }
                    return;
                }

                if (!proxy::is_relay_datagram_sign_of_life(true, static_cast<std::size_t>(received)))
                {
                    // An empty datagram is not relayed traffic (it cannot hold a SOCKS5 UDP
                    // header), so it is not a sign of life, as for the per-port UDP sockets.
                    continue;
                }

                ++stage_relay_datagrams_received_;

                typename dns_relay_session<client_t, client_hash>::answer result;
                {
                    std::scoped_lock lock(lock_);
                    if (owner->retiring.load(std::memory_order_acquire))
                    {
                        ++stage_answers_unmatched_;
                        return;
                    }
                    result = session_.prepare_answer(buffer.data(), static_cast<std::size_t>(received),
                        [](const client_t& client)
                        {
                            return std::pair{ reinterpret_cast<const uint8_t*>(&client.endpoint.ip), own_address_size };
                        },
                        answer.data(), answer.size(), std::chrono::steady_clock::now());
                }

                if (result.outcome != dns_relay_answer::deliver)
                {
                    ++dropped_unmatched_answers_;
                    ++stage_answers_unmatched_;
                    continue;
                }

                const auto [to, to_size] = sockaddr_from(*result.client);
                if (sendto(listener_socket_, reinterpret_cast<const char*>(answer.data()), static_cast<int>(result.size),
                    0, reinterpret_cast<const sockaddr*>(&to), to_size) == SOCKET_ERROR)
                {
                    ++dropped_send_failures_;
                    ++stage_answer_delivery_failures_;
                }
                else
                {
                    ++stage_answers_delivered_;
                }
            }
        }

        void maintenance_loop()
        {
            using namespace std::chrono_literals;

            std::unique_lock lock(lock_);
            while (!stopping_.load(std::memory_order_acquire))
            {
                maintenance_cv_.wait_for(lock, 1s, [this]
                {
                    return stopping_.load(std::memory_order_acquire) ||
                        (association_ && association_->failed.load(std::memory_order_acquire)) ||
                        (!association_ && !waiting_.empty() && session_.may_open(std::chrono::steady_clock::now()));
                });
                if (stopping_.load(std::memory_order_acquire))
                    break;

                try
                {
                    maintain(lock);
                }
                catch (const std::exception& e)
                {
                    if (!lock.owns_lock())
                        lock.lock();
                    NETLIB_ERROR("DNS relay: maintenance failed: {}", e.what());
                }
            }
        }

        /// One maintenance pass. Called with lock_ held; may release it for blocking work.
        void maintain(std::unique_lock<std::mutex>& lock)
        {
            const auto now = std::chrono::steady_clock::now();

            // Retire an association whose relay or control connection failed, or that has
            // stopped answering.
            if (association_)
            {
                const char* reason = nullptr;
                auto close = dns_association_close::normal;
                if (association_->failed.load(std::memory_order_acquire))
                {
                    reason = "the UDP relay socket failed";
                    close = dns_association_close::relay_failed;
                }
                else if (control_channel_closed(association_->control, upstream_options_, association_->control_state, now))
                {
                    close = dns_control_close_reason(association_->control_state.graceful_close_seen);
                    reason = close == dns_association_close::grace_expired
                        ? "the post-FIN grace of the SOCKS5 control connection ran out"
                        : "the SOCKS5 control connection closed";
                }
                else if (session_.expire(now))
                {
                    reason = "queries stopped being answered";
                    close = dns_association_close::silent;
                }

                if (reason)
                {
                    auto retired = std::move(association_);
                    // Fence off the retiring reader (it checks this under lock_), so a late
                    // datagram cannot touch the session after the closure is recorded.
                    retired->retiring.store(true, std::memory_order_release);
                    const auto age = std::chrono::duration_cast<std::chrono::seconds>(session_.association_age(now));
                    const auto report = session_.on_closed(now, close);

                    if (session_.may_open(now))
                    {
                        NETLIB_INFO("DNS relay: closing the SOCKS5 UDP association with {} because {}; it is "
                            "reopened on the next query", upstream_.to_string(), reason);
                    }
                    else
                    {
                        const auto retry = std::chrono::duration_cast<std::chrono::seconds>(session_.next_attempt() - now);
                        NETLIB_INFO("DNS relay: closing the SOCKS5 UDP association with {} because {}; next "
                            "attempt in {} s", upstream_.to_string(), reason, retry.count());
                        // Queries queued meanwhile cannot wait out a backoff.
                        dropped_unavailable_ += waiting_.drop_all();
                    }

                    switch (report)
                    {
                    case dns_association_report::no_answer:
                        NETLIB_WARNING("DNS relay: no answer came back through the SOCKS5 UDP association with {}: "
                            "either its UDP relay does not work, or the DNS servers Windows queries cannot be "
                            "reached from the proxy (consider a DNS serverOverride). UDP DNS fails until an "
                            "answer arrives.", upstream_.to_string());
                        break;
                    case dns_association_report::ended_early:
                        NETLIB_WARNING("DNS relay: the SOCKS5 UDP association with {} ended {} s after it opened ({}), "
                            "before any answer arrived. UDP DNS fails until an association works.",
                            upstream_.to_string(), age.count(), reason);
                        break;
                    case dns_association_report::relay_unusable:
                        NETLIB_WARNING("DNS relay: no query could be sent through the SOCKS5 UDP relay of {} (the "
                            "relay socket failed). UDP DNS fails until an association works.", upstream_.to_string());
                        break;
                    case dns_association_report::none:
                        break;
                    }
                    lock.unlock();
                    close_association(std::move(retired));
                    lock.lock();
                    // After the reader is joined, so datagrams it was still handling are counted.
                    report_stages(dns_stage_report_reason::association_closed, std::chrono::steady_clock::now());
                    return;
                }
            }
            else
            {
                session_.expire_closed(now);
            }

            dropped_unavailable_ += waiting_.drop_stale(now);
            if (!association_ && !waiting_.empty() && session_.may_open(now))
                open_association(lock);

            report_drops(now, false);
            report_stages(dns_stage_report_reason::periodic, now);
        }

        /// Snapshot of the per-stage counters.
        [[nodiscard]] dns_relay_stage_snapshot stage_snapshot() const noexcept
        {
            dns_relay_stage_snapshot snapshot;
            snapshot.listener_received = stage_listener_received_.load(std::memory_order_relaxed);
            snapshot.listener_receive_errors = stage_listener_receive_errors_.load(std::memory_order_relaxed);
            snapshot.relay_sends_ok = stage_relay_sends_ok_.load(std::memory_order_relaxed);
            snapshot.relay_send_failures = stage_relay_send_failures_.load(std::memory_order_relaxed);
            snapshot.last_relay_send_error = stage_last_relay_send_error_.load(std::memory_order_relaxed);
            snapshot.relay_datagrams_received = stage_relay_datagrams_received_.load(std::memory_order_relaxed);
            snapshot.answers_delivered = stage_answers_delivered_.load(std::memory_order_relaxed);
            snapshot.answer_delivery_failures = stage_answer_delivery_failures_.load(std::memory_order_relaxed);
            snapshot.answers_unmatched = stage_answers_unmatched_.load(std::memory_order_relaxed) +
                stage_relay_datagrams_discarded_.load(std::memory_order_relaxed);
            snapshot.dropped_unauthorized = dropped_unauthorized_.load(std::memory_order_relaxed);
            snapshot.dropped_refused = dropped_refused_.load(std::memory_order_relaxed);
            snapshot.dropped_malformed = dropped_malformed_.load(std::memory_order_relaxed);
            snapshot.dropped_unavailable = dropped_unavailable_.load(std::memory_order_relaxed);
            // Called with lock_ held (or after the threads are joined), which guards waiting_.
            snapshot.queries_waiting = waiting_.size();
            return snapshot;
        }

        /// Logs the per-stage counters at Debug when the schedule says so (see
        /// dns_stage_report_schedule). Cumulative since the relay started.
        void report_stages(const dns_stage_report_reason reason, const std::chrono::steady_clock::time_point now)
        {
            if (logger::get_log_level() < log_level::debug)
                return;

            const auto c = stage_snapshot();
            if (!stage_report_schedule_.should_report(reason, c, now))
                return;

            const char* when = reason == dns_stage_report_reason::stopped ? "final summary"
                : reason == dns_stage_report_reason::association_closed ? "association closed" : "periodic";
            NETLIB_DEBUG("DNS relay: stage counters ({}, {}): {} datagrams received on the listener "
                "({} listener receive errors), {} queries sent to the SOCKS5 relay, {} relay send failures "
                "(last WSA error {}), {} datagrams received from the relay, {} answers delivered to clients, "
                "{} answer deliveries failed, {} relay datagrams unmatched or dropped; queries dropped: "
                "{} not from a redirected DNS client, {} refused destination, {} malformed, {} no association "
                "available, {} waiting for an association",
                when, address_type_t::af_type == AF_INET ? "IPv4" : "IPv6",
                c.listener_received, c.listener_receive_errors, c.relay_sends_ok, c.relay_send_failures,
                c.last_relay_send_error, c.relay_datagrams_received, c.answers_delivered,
                c.answer_delivery_failures, c.answers_unmatched, c.dropped_unauthorized, c.dropped_refused,
                c.dropped_malformed, c.dropped_unavailable, c.queries_waiting);
        }

        /// Opens an association for the waiting queries. Called with lock_ held; releases it
        /// for the blocking SOCKS5 exchange.
        void open_association(std::unique_lock<std::mutex>& lock)
        {
            lock.unlock();
            auto opened = connect_association();
            lock.lock();
            const auto now = std::chrono::steady_clock::now();

            if (opened && !stopping_.load(std::memory_order_acquire))
            {
                try
                {
                    opened->reader = std::thread(&socks5_dns_udp_relay::reader_loop, this, opened.get());
                }
                catch (const std::exception& e)
                {
                    NETLIB_ERROR("DNS relay: failed to start the UDP relay reader: {}", e.what());
                    lock.unlock();
                    close_association(std::move(opened));
                    lock.lock();
                }
            }

            if (!opened || stopping_.load(std::memory_order_acquire))
            {
                if (opened)
                {
                    lock.unlock();
                    close_association(std::move(opened));
                    lock.lock();
                    return;
                }

                if (stopping_.load(std::memory_order_acquire))
                    return;

                const bool first_failure = session_.on_open_failed(now);
                dropped_unavailable_ += waiting_.drop_all();
                const auto retry = std::chrono::duration_cast<std::chrono::seconds>(session_.next_attempt() - now);
                if (first_failure)
                {
                    NETLIB_WARNING("DNS relay: could not open a SOCKS5 UDP association with {}; UDP DNS is "
                        "dropped until one opens (next attempt in {} s)", upstream_.to_string(), retry.count());
                }
                else
                {
                    NETLIB_DEBUG("DNS relay: SOCKS5 UDP association attempt failed again; next attempt in {} s",
                        retry.count());
                }
                return;
            }

            NETLIB_INFO("DNS relay: SOCKS5 UDP association with {} opened", upstream_.to_string());
            session_.on_opened(now);
            association_ = std::move(opened);

            // Opening can take seconds; queries Windows has given up on are not sent late.
            dropped_unavailable_ += waiting_.drop_stale(now);
            for (auto& query : waiting_.take_all())
                send_query_locked(query.client, query.datagram);
        }

        /// Blocking: SOCKS5 connect, authentication, UDP ASSOCIATE and relay socket. Lock not
        /// held. stop() interrupts it (see stop()). The relay endpoint is reported before the
        /// relay socket exists, so the recursion guard knows it before anything is sent to it.
        std::unique_ptr<association> connect_association()
        {
            auto control = association_client_.connect_to_socks5_proxy(upstream_.ip, upstream_.port, &stopping_);
            if (control == INVALID_SOCKET)
                return nullptr;

            {
                std::scoped_lock lock(handshake_lock_);
                if (stopping_.load(std::memory_order_acquire))
                {
                    closesocket(control);
                    return nullptr;
                }
                handshake_socket_ = control;
            }

            std::optional<endpoint_t> relay_endpoint;
            try
            {
                auto negotiate_ctx = std::make_unique<negotiate_context_t>(address_type_t{}, 0,
                    credentials_ ? std::optional(credentials_->first) : std::nullopt,
                    credentials_ ? std::optional(credentials_->second) : std::nullopt,
                    upstream_options_);
                relay_endpoint = association_client_.associate_to_socks5_proxy(control, upstream_.ip, negotiate_ctx);
            }
            catch (const std::exception& e)
            {
                NETLIB_DEBUG("DNS relay: SOCKS5 UDP ASSOCIATE failed: {}", e.what());
                relay_endpoint.reset();
            }

            {
                std::scoped_lock lock(handshake_lock_);
                handshake_socket_ = INVALID_SOCKET;
            }

            if (!relay_endpoint || stopping_.load(std::memory_order_acquire))
            {
                closesocket(control);
                return nullptr;
            }

            enable_keepalive(control);

            if (relay_endpoint_observed_)
                relay_endpoint_observed_(*relay_endpoint);

            const auto relay = association_client_.create_relay_socket(*relay_endpoint);
            if (relay == INVALID_SOCKET)
            {
                closesocket(control);
                return nullptr;
            }
            set_receive_timeout(relay);

            auto result = std::make_unique<association>();
            result->control = control;
            result->relay = relay;
            return result;
        }

        /// Stops the association's reader and closes its sockets. Lock not held.
        static void close_association(std::unique_ptr<association> retired)
        {
            if (!retired)
                return;

            retired->retiring.store(true, std::memory_order_release);
            if (retired->reader.joinable())
                retired->reader.join();
            if (retired->relay != INVALID_SOCKET)
                closesocket(retired->relay);
            if (retired->control != INVALID_SOCKET)
                closesocket(retired->control);
        }

        /// Whether the SOCKS5 control connection has closed. Over TLS no data is expected on it after the
        /// UDP ASSOCIATE reply, so readable data (a close_notify) or EOF both mean the association has
        /// ended. On a plain TCP transport a FIN is remembered, and the association is retired only
        /// when no datagram has been received from the relay for control_eof_grace after it (or after
        /// the last such datagram); a reset after a FIN follows the same rule. The decision is
        /// is_control_channel_closed() in udp_control_channel_policy.h, shared with the per-port UDP
        /// sockets. A WSAETIMEDOUT (keepalive gave up) is a hard error there since 2.9.1. Zero-timeout select: never blocks.
        [[nodiscard]] bool control_channel_closed(const SOCKET control,
            const socks5_upstream_options& upstream_options, control_channel_state& state,
            const std::chrono::steady_clock::time_point now) noexcept
        {
            fd_set read_set;
            FD_ZERO(&read_set);
            FD_SET(control, &read_set);
            timeval timeout{};

            const auto select_result = select(0, &read_set, nullptr, nullptr, &timeout);
            const auto select_error = select_result == SOCKET_ERROR ? WSAGetLastError() : 0;

            auto recv_result = 0;
            auto recv_error = 0;
            if (select_result > 0)
            {
                char pending_byte{};
                recv_result = recv(control, &pending_byte, 1, MSG_PEEK);
                recv_error = recv_result == SOCKET_ERROR ? WSAGetLastError() : 0;
            }
            const auto probe = proxy::make_control_channel_probe(select_result, select_error, recv_result, recv_error);

            return proxy::is_control_channel_closed(
                proxy::control_channel_transport_of(upstream_options.is_tls()),
                probe, state, session_.last_relay_datagram(), now);
        }

        /// Logs what was dropped since the last report: at most every 30 seconds, and on stop().
        void report_drops(const std::chrono::steady_clock::time_point now, const bool final_report)
        {
            const auto unauthorized = dropped_unauthorized_.load(std::memory_order_relaxed);
            const auto refused = dropped_refused_.load(std::memory_order_relaxed);
            const auto malformed = dropped_malformed_.load(std::memory_order_relaxed);
            const auto unavailable = dropped_unavailable_.load(std::memory_order_relaxed);
            const auto unmatched = dropped_unmatched_answers_.load(std::memory_order_relaxed);
            const auto send_failures = dropped_send_failures_.load(std::memory_order_relaxed);
            const auto total = unauthorized + refused + malformed + unavailable + unmatched + send_failures;

            if (total == reported_drops_ || (!final_report && now - last_report_ < report_interval))
                return;

            NETLIB_INFO("DNS relay: dropped so far: {} queries while no SOCKS5 UDP association was available, "
                "{} not from a redirected DNS client, {} naming a destination other than the queried server or the "
                "override, or from a loopback address, {} malformed (no SOCKS5 header of this family or no DNS "
                "question), {} answers matching no query, "
                "{} send failures", unavailable, unauthorized, refused, malformed, unmatched, send_failures);
            reported_drops_ = total;
            last_report_ = now;
        }
    };
}
