#pragma once

#include <limits>

#include "udp_control_channel_policy.h"

namespace proxy
{
    template <net::ip_address T>
    class socks5_udp_proxy_socket;

    template <net::ip_address T>
    struct socks5_udp_per_io_context : WSAOVERLAPPED  // NOLINT(clang-diagnostic-padded)
    {
        /**
         * @brief Constructs a per-I/O context for SOCKS5 UDP proxy operations.
         *
         * @param io_operation The type of proxy I/O operation (read, write, etc).
         * @param socket Shared pointer to the associated socks5_udp_proxy_socket instance.
         * @param is_local True if the operation is for the local socket, false for the remote socket.
         */
        socks5_udp_per_io_context(const proxy_io_operation io_operation,
            std::shared_ptr<socks5_udp_proxy_socket<T>> socket,
            const bool is_local)
            : WSAOVERLAPPED{ 0, 0, {{.Offset = 0, .OffsetHigh = 0}}, nullptr },
              proxy_socket_ptr(std::move(socket)),
              io_operation(io_operation),
              is_local(is_local)
        {
        }

        /**
         * @brief Allocates and initializes a new per-I/O context for a UDP proxy operation.
         *
         * Optionally allocates a packet buffer of the specified size using the socket's packet pool.
         *
         * @param io_operation The type of proxy I/O operation.
         * @param socket Shared pointer to the associated socks5_udp_proxy_socket instance.
         * @param is_local True if the operation is for the local socket, false for the remote socket.
         * @param size Optional size of the packet buffer to allocate (default: 0, no buffer).
         * @return Pointer to the allocated context, or nullptr on failure.
         */
        static socks5_udp_per_io_context* allocate_io_context(
            const proxy_io_operation io_operation,
            const std::shared_ptr<socks5_udp_proxy_socket<T>>& socket,
            const bool is_local,
            const uint32_t size = 0)
        {
            auto* context = new(std::nothrow) socks5_udp_per_io_context(io_operation, socket, is_local);
            if (!context)
                return nullptr;

            if (size)
            {
                context->wsa_buf = socket->allocate_packet(size);

                if (!context->wsa_buf)
                {
                    delete context;
                    return nullptr;
                }
            }

            return context;
        }

        /**
        * @brief Releases a per-I/O context and its associated packet buffer.
        *
        * Frees the packet buffer (if any) using the socket's packet pool, then deletes the context.
        *
        * @param context Pointer to the context to release.
        */
        static void release_io_context(socks5_udp_per_io_context* context)
        {
            if (!context)
                return;

            if (context->proxy_socket_ptr && context->wsa_buf)
            {
                context->proxy_socket_ptr->release_packet(std::move(context->wsa_buf));
            }

            delete context;
        }
        
        /// Shared pointer to the associated SOCKS5 UDP proxy socket.
        std::shared_ptr<socks5_udp_proxy_socket<T>> proxy_socket_ptr;
        /// Unique pointer to the packet buffer for this I/O operation.
        std::unique_ptr<net_packet_t> wsa_buf{ nullptr };
        /// The type of proxy I/O operation (read, write, etc).
        proxy_io_operation io_operation;
        /// True if the operation is for the local socket, false for the remote socket.
        bool is_local;
    };

    /**
    * @class socks5_udp_proxy_socket
    * @brief Implements a UDP proxy socket that relays UDP packets through a SOCKS5 proxy server.
    *
    * This class manages the lifecycle and I/O operations of a UDP relay session via a SOCKS5 proxy.
    * It handles asynchronous packet forwarding between a local UDP socket and a remote UDP endpoint
    * provided by the SOCKS5 proxy, using Windows overlapped I/O and completion ports for scalability.
    *
    * Key features:
    * - Manages local and remote UDP sockets, and the associated SOCKS5 TCP control connection.
    * - Uses a shared packet pool for efficient buffer management.
    * - Supports asynchronous send/receive operations with per-I/O context structures.
    * - Tracks session state and provides cleanup when a session is idle or closed.
    * - Integrates with a logging framework for diagnostics and debugging.
    *
    * @tparam T Address type (e.g., IPv4 or IPv6) used for remote peer addressing.
    */
    template <net::ip_address T>
    class socks5_udp_proxy_socket final : public netlib::log::logger<socks5_udp_proxy_socket<T>>,  // NOLINT(clang-diagnostic-padded)
        public std::enable_shared_from_this<socks5_udp_proxy_socket<T>>
    {
    public:
        /**
         * @brief Size of the send/receive buffer for UDP packets (64 KiB).
         *
         * This constant defines the maximum buffer size for UDP packet transmission and reception.
         */
        constexpr static size_t send_receive_buffer_size = 256ull * 256ull;

        /**
         * @brief Type aliases for logging, address, negotiation context, and per-I/O context.
         *
         * - log_level: Logging level enumeration used for this proxy socket.
         * - logger: Logger base class for logging within the proxy socket.
         * - address_type_t: Address type (e.g., IPv4 or IPv6) used by the proxy socket.
         * - negotiate_context_t: Type holding SOCKS5 negotiation context (credentials, target address, etc.).
         * - per_io_context_t: Per-I/O context type for managing asynchronous operations.
         */
        using log_level = netlib::log::log_level;
        using logger = netlib::log::logger<socks5_udp_proxy_socket>;
        using address_type_t = T;
        using negotiate_context_t = socks5_negotiate_context<T>;
        using per_io_context_t = socks5_udp_per_io_context<T>;

    private:
        /// <summary>
        /// Timestamp of the last processed packet for this session.
        /// Used to determine session activity and for idle timeout checks.
        /// Stored as steady_clock ticks: written by the I/O completion threads and read by the
        /// removal scan, so it is atomic.
        /// </summary>
        std::atomic<std::int64_t> timestamp_ticks_;

        /// <summary>
        /// SOCKS5 TCP control connection socket used for UDP association with the proxy server.
        /// </summary>
        SOCKET socks_socket_;

        /// Serializes control-socket polling with teardown. The UDP relay does not otherwise read
        /// this socket after negotiation, so the maintenance thread polls it for peer closure.
        mutable std::mutex socks_socket_lock_;

        /// FIN/grace bookkeeping of the control connection (udp_control_channel_policy.h). Guarded by
        /// socks_socket_lock_.
        mutable control_channel_state control_channel_state_;

        /// steady_clock ticks of the last datagram received from the relay, or no_relay_datagram.
        /// Written by the completion thread, read by the maintenance thread.
        static constexpr std::int64_t no_relay_datagram = (std::numeric_limits<std::int64_t>::min)();
        std::atomic<std::int64_t> last_relay_datagram_ticks_{ no_relay_datagram };

        /// <summary>
        /// Shared pointer to the packet pool for efficient allocation and reuse of network packet buffers.
        /// </summary>
        std::shared_ptr<packet_pool> packet_pool_;

        /// <summary>
        /// Local UDP socket used to receive and send packets from/to the client application.
        /// </summary>
        SOCKET local_socket_;

        /// <summary>
        /// Remote UDP socket used to relay packets to and from the SOCKS5 proxy server.
        /// </summary>
        SOCKET remote_socket_;

        /// <summary>
        /// Address structure representing the local socket's destination address for outgoing packets.
        /// </summary>
        SOCKADDR_STORAGE local_address_sa_{};

        /// <summary>
        /// Unique pointer to the negotiation context containing authentication and session information.
        /// </summary>
        std::unique_ptr<negotiate_context_t> negotiate_ctx_;

        /// <summary>
        /// How the control connection reaches the proxy; decides what counts as "closed"
        /// (see udp_control_channel_policy.h). Read from the negotiation context at construction.
        /// </summary>
        const control_channel_transport control_transport_;

        /// <summary>
        /// Buffer for receiving data from the remote UDP socket (SOCKS5 proxy).
        /// </summary>
        std::array<char, send_receive_buffer_size> from_remote_to_local_buffer_{};

        /// <summary>
        /// WSABUF structure for overlapped I/O operations on the remote UDP socket.
        /// </summary>
        WSABUF remote_recv_buf_{
            static_cast<ULONG>(from_remote_to_local_buffer_.size()), from_remote_to_local_buffer_.data()
        };

        /// <summary>
        /// Per-I/O context for receiving data from the remote UDP socket.
        /// Initialized with nullptr, set later via initialize_io_contexts().
        /// </summary>
        per_io_context_t io_context_recv_from_remote_{ proxy_io_operation::relay_io_read, nullptr, false };

        /// <summary>
        /// Remote peer's address (IPv4 or IPv6) as assigned by the SOCKS5 proxy.
        /// </summary>
        address_type_t remote_peer_address_;

        /// <summary>
        /// Remote peer's UDP port number as assigned by the SOCKS5 proxy.
        /// </summary>
        uint16_t remote_peer_port_;

        /// <summary>
        /// Atomic flag indicating whether the session is ready for removal and cleanup.
        /// </summary>
        std::atomic_bool ready_for_removal_{ false };
        bool removal_armed_ = false;  ///< Set on the first removal pass; the next pass releases the self-reference.

        /// <summary>
        /// Count of overlapped I/O operations posted on this socket that have not yet completed.
        /// Incremented (io_posted) immediately before each WSARecv/WSASend/WSASendTo and decremented
        /// (io_completed) once per completion, and on a synchronous post failure. is_ready_for_removal()
        /// releases the self-reference only when this is zero -- a genuine "no completion can still
        /// reference our io_context member" guarantee rather than a wall-clock grace.
        /// </summary>
        std::atomic<long> outstanding_io_{ 0 };

        /**
         * @brief Checks whether the SOCKS5 UDP control connection was closed by the proxy.
         *
         * A SOCKS5 UDP association lasts as long as its TCP control connection, but what a
         * server does with that connection after the ASSOCIATE reply differs. Over TLS nothing
         * more is expected, so readable data (the encrypted close_notify) or EOF means the
         * relay must be retired. On a plain TCP transport some servers half-close the connection
         * and keep relaying, so a FIN is remembered, and the association is retired only when no
         * datagram has been received from the relay for control_eof_grace after it (or after the
         * last such datagram). The decision is is_control_channel_closed() in
         * udp_control_channel_policy.h; this function only polls the socket. The zero-timeout
         * select keeps the maintenance scan non-blocking. After a FIN the socket stays readable,
         * so each pass costs one select() and one MSG_PEEK recv() per association (needed to see
         * a later reset), and nothing is logged or allocated.
         */
        [[nodiscard]] bool is_control_channel_closed() const noexcept
        {
            std::scoped_lock lock(socks_socket_lock_);
            if (socks_socket_ == static_cast<SOCKET>(INVALID_SOCKET))
                return true;

            fd_set read_set;
            FD_ZERO(&read_set);
            FD_SET(socks_socket_, &read_set);
            timeval timeout{};

            const auto select_result = select(0, &read_set, nullptr, nullptr, &timeout);
            const auto select_error = select_result == SOCKET_ERROR ? WSAGetLastError() : 0;

            auto recv_result = 0;
            auto recv_error = 0;
            if (select_result > 0)
            {
                char pending_byte{};
                recv_result = recv(socks_socket_, &pending_byte, 1, MSG_PEEK);
                recv_error = recv_result == SOCKET_ERROR ? WSAGetLastError() : 0;
            }
            const auto probe = proxy::make_control_channel_probe(select_result, select_error, recv_result, recv_error);

            return proxy::is_control_channel_closed(control_transport_, probe, control_channel_state_,
                last_relay_datagram(), std::chrono::steady_clock::now());
        }

        /// Whether a FIN (or data) was remembered on a plain TCP control connection, so a retire
        /// decided by the control-channel check is a post-FIN grace retire rather than a reset.
        [[nodiscard]] bool control_fin_seen() const noexcept
        {
            std::scoped_lock lock(socks_socket_lock_);
            return control_channel_state_.graceful_close_seen;
        }

        /// When a packet was last processed in either direction.
        [[nodiscard]] std::chrono::steady_clock::time_point last_activity() const noexcept
        {
            return std::chrono::steady_clock::time_point(
                std::chrono::steady_clock::duration(timestamp_ticks_.load(std::memory_order_relaxed)));
        }

        /// When a datagram was last received from the relay (not sent to it), if any.
        [[nodiscard]] std::optional<std::chrono::steady_clock::time_point> last_relay_datagram() const noexcept
        {
            const auto ticks = last_relay_datagram_ticks_.load(std::memory_order_acquire);
            if (ticks == no_relay_datagram)
                return std::nullopt;
            return std::chrono::steady_clock::time_point(std::chrono::steady_clock::duration(ticks));
        }

        void close_control_channel() noexcept
        {
            std::scoped_lock lock(socks_socket_lock_);
            if (socks_socket_ == static_cast<SOCKET>(INVALID_SOCKET))
                return;

            CancelIoEx(reinterpret_cast<HANDLE>(socks_socket_), nullptr);  // NOLINT(performance-no-int-to-ptr)
            closesocket(socks_socket_);
            socks_socket_ = INVALID_SOCKET;
        }

    public:
        /**
         * @brief Constructs a SOCKS5 UDP proxy socket instance.
         *
         * Initializes all internal state for a UDP relay session through a SOCKS5 proxy.
         * Sets up the local and remote sockets, packet pool, addressing, negotiation context,
         * and logging configuration. The timestamp is initialized to the current time.
         *
         * @param socks_socket      SOCKS5 TCP control connection socket (for UDP association).
         * @param packet_pool       Shared pointer to the packet pool for buffer management.
         * @param local_socket      Local UDP socket for client communication.
         * @param local_address_sa  Local socket's destination address for outgoing packets.
         * @param remote_socket     Remote UDP socket for communication with the SOCKS5 proxy.
         * @param remote_address    Remote peer address (IPv4 or IPv6) assigned by the proxy.
         * @param remote_port       Remote peer UDP port assigned by the proxy.
         * @param negotiate_ctx     Unique pointer to the negotiation context (auth/session info).
         * @param log_level         Logging level for this socket (default: error).
         * @param log_stream        Optional output stream for logging (default: std::nullopt).
         */
        socks5_udp_proxy_socket(const SOCKET socks_socket, const std::shared_ptr<packet_pool>& packet_pool, const SOCKET& local_socket,
            const SOCKADDR_STORAGE& local_address_sa, const SOCKET remote_socket,
            address_type_t remote_address, const uint16_t remote_port,
            std::unique_ptr<negotiate_context_t> negotiate_ctx,
            const log_level log_level = log_level::error,
            std::shared_ptr<std::ostream> log_stream = nullptr)
            : logger(log_level, std::move(log_stream)),
            timestamp_ticks_{ std::chrono::steady_clock::now().time_since_epoch().count() },
            socks_socket_(socks_socket),
            packet_pool_(packet_pool),
            local_socket_(local_socket),
            remote_socket_(remote_socket),
            local_address_sa_(local_address_sa),
            negotiate_ctx_(std::move(negotiate_ctx)),
            control_transport_(proxy::control_channel_transport_of(
                negotiate_ctx_ && negotiate_ctx_->upstream_options.is_tls())),
            remote_peer_address_(remote_address),
            remote_peer_port_(remote_port)
        {
            enable_control_keepalive();
        }

        /// Keepalive on the control connection (first probe after 60 s idle, then every 10 s), the
        /// same as the DNS relay's: a connection that disappeared silently (NAT timeout, server
        /// crash) ends with a WSAETIMEDOUT error, which the policy treats like a reset. Nothing is
        /// ever sent on this socket by the relay itself, so without it no error would arrive. SIO_KEEPALIVE_VALS (<mstcpip.h>)
        /// works on every supported Windows version.
        void enable_control_keepalive() const noexcept
        {
            if (socks_socket_ == static_cast<SOCKET>(INVALID_SOCKET))
                return;
            tcp_keepalive values{};
            values.onoff = 1;
            values.keepalivetime = 60 * 1000;
            values.keepaliveinterval = 10 * 1000;
            DWORD bytes_returned = 0;
            if (WSAIoctl(socks_socket_, SIO_KEEPALIVE_VALS, &values, sizeof(values), nullptr, 0, &bytes_returned,
                nullptr, nullptr) == SOCKET_ERROR)
            {
                NETLIB_DEBUG("Failed to set keepalive on the SOCKS5 UDP control connection: {}", WSAGetLastError());
            }
        }

        /**
         * @brief Initializes the per-I/O contexts with shared_ptr to this socket.
         *
         * Must be called after the socket is managed by a shared_ptr.
         * Uses shared_from_this() to obtain a shared_ptr to this instance.
         */
        void initialize_io_contexts()
        {
            auto self = this->shared_from_this();
            io_context_recv_from_remote_.proxy_socket_ptr = self;
        }

        /**
         * @brief Destructor. Cleans up sockets and releases resources.
         *
         * Explicitly cancels all pending I/O operations on the sockets before closing them.
         * This ensures that no completion callbacks will be invoked after the socket is destroyed,
         * preventing use-after-free errors. After canceling I/O, closes the remote UDP socket
         * and the SOCKS5 TCP control socket if they are valid.
         */
        ~socks5_udp_proxy_socket()
        {
            if (remote_socket_ != static_cast<SOCKET>(INVALID_SOCKET))
            {
                // Cancel all pending I/O operations on the remote socket before closing
                // This prevents completion callbacks from being invoked after destruction
                CancelIoEx(reinterpret_cast<HANDLE>(remote_socket_), nullptr);  // NOLINT(performance-no-int-to-ptr)
                closesocket(remote_socket_);
                remote_socket_ = INVALID_SOCKET;
            }

            close_control_channel();
        }

        /**
         * @brief Move constructor (deleted).
         *
         * Moving socks5_udp_proxy_socket instances is not safe because:
         * - WSAOVERLAPPED structures cannot be relocated while I/O operations are pending
         * - Per-I/O contexts contain pointers that would become invalid after a move
         * - The class is designed to be used via shared_ptr and managed by the proxy server
         *
         * @param other The socks5_udp_proxy_socket instance to move from (not allowed).
         */
        socks5_udp_proxy_socket(socks5_udp_proxy_socket&& other) = delete;

        /**
         * @brief Move assignment operator (deleted).
         *
         * Moving socks5_udp_proxy_socket instances is not safe because:
         * - WSAOVERLAPPED structures cannot be relocated while I/O operations are pending
         * - Per-I/O contexts contain pointers that would become invalid after a move
         * - The class is designed to be used via shared_ptr and managed by the proxy server
         *
         * @param other The socks5_udp_proxy_socket instance to move from (not allowed).
         * @return Reference to this instance.
         */
        socks5_udp_proxy_socket& operator=(socks5_udp_proxy_socket&& other) = delete;

        /**
         * @brief Deleted copy constructor.
         *
         * Copying is not allowed for socks5_udp_proxy_socket instances as they manage
         * unique resources like sockets and negotiation contexts that cannot be safely copied.
         */
        socks5_udp_proxy_socket(const socks5_udp_proxy_socket&) = delete;

        /**
         * @brief Deleted copy assignment operator.
         *
         * Copy assignment is not allowed for socks5_udp_proxy_socket instances as they manage
         * unique resources like sockets and negotiation contexts that cannot be safely copied.
         */
        socks5_udp_proxy_socket& operator=(const socks5_udp_proxy_socket&) = delete;

        /**
         * @brief Allocates a network packet buffer of the specified size from the packet pool.
         *
         * @param size The minimum required buffer size in bytes.
         * @return Unique pointer to a net_packet_t, or nullptr on failure.
         */
        std::unique_ptr<net_packet_t> allocate_packet(const uint32_t size) const
        {
            return packet_pool_->allocate(size);
        }

        /**
         * @brief Returns a packet buffer to the pool for reuse.
         *
         * The buffer is placed in the appropriate internal pool based on its size.
         * If the pool for that size is full, the buffer is destroyed.
         *
         * @param packet Unique pointer to the packet buffer to free.
         */
        void release_packet(std::unique_ptr<net_packet_t> packet) const
        {
            packet_pool_->free(std::move(packet));
        }

        /**
         * @brief Associates the remote socket with an I/O completion port.
         *
         * @param completion_key The completion key to associate with the socket.
         * @param completion_port Reference to the I/O completion port.
         * @return True if the association succeeded, false otherwise.
         */
        bool associate_to_completion_port(const ULONG_PTR completion_key,
            const netlib::winsys::io_completion_port& completion_port) const
        {
            if (remote_socket_ != static_cast<SOCKET>(INVALID_SOCKET))
                return completion_port.associate_socket(remote_socket_, completion_key);

            return false;
        }

        /**
         * @brief Marks the proxy socket as ready for removal and cleanup.
         *
         * This is typically called when a connection is closed or an error occurs.
         */
        void close_client()
        {
            // Cancel pending I/O and close the sockets immediately so their queued completions
            // drain and the handles are released, instead of waiting for a destructor that the
            // per-I/O self-reference would otherwise prevent from ever running. Idempotent.
            if (remote_socket_ != static_cast<SOCKET>(INVALID_SOCKET))
            {
                CancelIoEx(reinterpret_cast<HANDLE>(remote_socket_), nullptr);  // NOLINT(performance-no-int-to-ptr)
                closesocket(remote_socket_);
                remote_socket_ = INVALID_SOCKET;
            }
            close_control_channel();
            ready_for_removal_.store(true);
        }

        // Overlapped-I/O accounting. io_posted() is called immediately before every WSARecv/
        // WSASend/WSASendTo post on this socket; io_completed() is called once per completion (from
        // the server IOCP handler) and on a synchronous post failure. See outstanding_io_.
        void io_posted() noexcept { outstanding_io_.fetch_add(1, std::memory_order_acq_rel); }
        void io_completed() noexcept { outstanding_io_.fetch_sub(1, std::memory_order_acq_rel); }

        // Current count of overlapped I/O operations posted on this socket that have not yet
        // completed. The server's stop() polls this for a precise per-socket drain before it
        // releases self-references and destroys the socket.
        [[nodiscard]] long outstanding_io() const noexcept { return outstanding_io_.load(std::memory_order_acquire); }

        // Break the per-I/O self-reference (the recv context's strong ref back to this socket)
        // so the object can finally be destroyed. Only safe once this socket's overlapped I/O
        // has drained (outstanding_io() == 0) and no completion is in flight. Idempotent.
        void release_self_reference() noexcept { io_context_recv_from_remote_.proxy_socket_ptr.reset(); }

        // Post an overlapped WSARecv/WSASend/WSASendTo with I/O accounting: count the op before
        // posting and undo the count if the post fails synchronously (no completion will arrive).
        // Returns SOCKET_ERROR on a synchronous hard failure (the count was undone); otherwise
        // returns 0 -- the post either completed inline or is pending (ERROR_IO_PENDING) and a
        // completion will arrive to balance the count. Most relay/inject posts go through these
        // wrappers; the two auto-ret WSARecv re-arm sites (process_receive_buffer_complete and
        // start_data_relay) do the same io_posted()/io_completed() accounting inline. Either way
        // every posted op is counted exactly once.
        int post_recv(const SOCKET s, const LPWSABUF buf, const LPWSAOVERLAPPED ctx) noexcept
        {
            io_posted();
            DWORD flags = 0;
            if ((::WSARecv(s, buf, 1, nullptr, &flags, ctx, nullptr) == SOCKET_ERROR) &&
                (ERROR_IO_PENDING != WSAGetLastError()))
            {
                io_completed();
                return SOCKET_ERROR;
            }
            return 0;
        }
        int post_send(const SOCKET s, const LPWSABUF buf, const LPWSAOVERLAPPED ctx) noexcept
        {
            io_posted();
            if ((::WSASend(s, buf, 1, nullptr, 0, ctx, nullptr) == SOCKET_ERROR) &&
                (ERROR_IO_PENDING != WSAGetLastError()))
            {
                io_completed();
                return SOCKET_ERROR;
            }
            return 0;
        }
        int post_sendto(const SOCKET s, const LPWSABUF buf, const LPWSAOVERLAPPED ctx,
            const sockaddr* to, const int tolen) noexcept
        {
            io_posted();
            if ((::WSASendTo(s, buf, 1, nullptr, 0, to, tolen, ctx, nullptr) == SOCKET_ERROR) &&
                (ERROR_IO_PENDING != WSAGetLastError()))
            {
                io_completed();
                return SOCKET_ERROR;
            }
            return 0;
        }

        /**
         * @brief Checks if the proxy socket is ready to be removed.
         *
         * The socket is considered ready for removal if it has been marked as such, if the SOCKS5
         * control connection counts as closed, or if no packets have been processed for more than
         * 5 minutes. For the control connection: over TLS any data, EOF or hard error closes it at
         * once; on plain TCP a reset before any FIN does so at once, while after a FIN (or data)
         * it counts as closed only when no datagram has been received from the relay for
         * control_eof_grace (see udp_control_channel_policy.h).
         *
         * @return True if the socket should be removed, false otherwise.
         */
        bool is_ready_for_removal()
        {
            using namespace std::chrono_literals;

            const auto explicitly_closed = ready_for_removal_.load();
            const auto control_channel_closed = !explicitly_closed && is_control_channel_closed();
            if (!explicitly_closed && !control_channel_closed &&
                (std::chrono::steady_clock::now() - last_activity() <= 5min))
                return false;

            if (control_channel_closed)
            {
                if (control_fin_seen())
                {
                    NETLIB_DEBUG("SOCKS5 UDP control channel: post-FIN grace ran out for relay {}:{}; retiring association",
                        remote_peer_address_, remote_peer_port_);
                }
                else
                {
                    NETLIB_DEBUG("SOCKS5 UDP control channel closed for relay {}:{}; retiring association",
                        remote_peer_address_, remote_peer_port_);
                }
            }

            // Ready (explicit close or idle timeout). Break the per-I/O self-reference cycle so
            // the destructor can run, but only after a one-cycle grace. First pass: close the
            // sockets so any still-armed overlapped I/O is cancelled. This MUST run before the
            // drain gate below -- an idle session always has a WSARecv pending on the remote
            // socket, so gating on outstanding_io_ first would return early forever and
            // close_client() (the only thing that cancels that recv) would never run, so the
            // I/O would never drain and the session would accumulate indefinitely.
            if (!removal_armed_)
            {
                close_client(); // idempotent: cancels pending I/O and closes the sockets
                removal_armed_ = true;
                return false;
            }

            // Do not release the self-reference until every overlapped I/O we posted has
            // completed. close_client() cancelled them on the arming pass above; each aborted
            // completion decrements outstanding_io_. A nonzero count means a completion could
            // still reference our io_context member after it (and this object) are freed.
            if (outstanding_io_.load(std::memory_order_acquire) != 0)
                return false;

            release_self_reference();
            return true;
        }

        /**
         * @brief Starts the SOCKS5 UDP proxy session, including negotiation and data relay.
         *
         * Attempts to negotiate credentials for both local and remote sockets. If both negotiations
         * complete immediately (or are not required), the method starts the data relay between the
         * local and remote sockets. If negotiation is asynchronous, data relay will be started
         * later from the negotiation completion handlers.
         *
         * @return true if the data relay was started immediately, false otherwise.
         */
        bool start()
        {
            if (local_negotiate() && (remote_negotiate()))
            {
                // if negotiate phase can be complete immediately (or not needed at all)
                // start data relay here
                return start_data_relay();
            }

            // otherwise start_data_relay should be called from 
            // process_receive_negotiate_complete/process_send_negotiate_complete
            return false;
        }

        /**
         * @brief Handler for completion of a receive operation during negotiation.
         *
         * This static method is intended to be overridden in derived classes to handle
         * protocol-specific negotiation steps when a receive operation completes.
         *
         * @param io_size   Number of bytes received.
         * @param io_context Pointer to the per-I/O context structure for the operation.
         */
        static void process_receive_negotiate_complete(const uint32_t io_size, per_io_context_t* io_context)
        {
        }

        /**
         * @brief Handler for completion of a send operation during negotiation.
         *
         * This static method is intended to be overridden in derived classes to handle
         * protocol-specific negotiation steps when a send operation completes.
         *
         * @param io_size   Number of bytes sent.
         * @param io_context Pointer to the per-I/O context structure for the operation.
         */
        static void process_send_negotiate_complete(const uint32_t io_size, per_io_context_t* io_context)
        {
        }

        /**
         * @brief Handles completion of a receive operation on the data relay path.
         *
         * Updates the session timestamp and relays received data between local and remote sockets.
         * If the data was received from the local socket, it is forwarded to the remote peer via the proxy.
         * If the data was received from the remote socket, it is forwarded to the local client.
         * Handles buffer management and error conditions.
         *
         * @param io_size   Number of bytes received.
         * @param io_context Pointer to the per-I/O context structure for the operation.
         */
        void process_receive_buffer_complete(const uint32_t io_size, per_io_context_t* io_context)
        {
            const auto received_at = std::chrono::steady_clock::now().time_since_epoch().count();
            timestamp_ticks_.store(received_at, std::memory_order_relaxed);
            if (proxy::is_relay_datagram_sign_of_life(!io_context->is_local, io_size))
            {
                // A datagram from the relay shows the relay is alive (the post-FIN grace rule).
                last_relay_datagram_ticks_.store(received_at, std::memory_order_release);
            }

            NETLIB_DEBUG("process_receive_buffer_complete: Processing {} bytes from {} socket ({}:{})",
                io_size, io_context->is_local ? "local" : "remote",
                remote_peer_address_, remote_peer_port_);

            if (io_context->is_local == true)
            {
                NETLIB_DEBUG("process_receive_buffer_complete: {}:{} received data from local socket: {} bytes",
                    remote_peer_address_, remote_peer_port_, io_size);

                NETLIB_DEBUG("process_receive_buffer_complete: Allocating I/O context for remote send operation");

                // Use shared_from_this() to get shared_ptr
                if (auto* io_context_send_to_remote = socks5_udp_per_io_context<T>::allocate_io_context(
                    proxy_io_operation::relay_io_write, this->shared_from_this(), false); io_context_send_to_remote)
                {
                    NETLIB_DEBUG("process_receive_buffer_complete: I/O context allocated, forwarding data to remote host");

                    // forward the received data to remote host
                    io_context_send_to_remote->wsa_buf = std::move(io_context->wsa_buf);

                    NETLIB_DEBUG("process_receive_buffer_complete: {}:{} sending {} bytes to remote socket",
                        remote_peer_address_, remote_peer_port_, io_size);

                    if (post_send(
                        remote_socket_,
                        io_context_send_to_remote->wsa_buf.get(),
                        io_context_send_to_remote) == SOCKET_ERROR)
                    {
                        const auto error = WSAGetLastError();
                        if (ready_for_removal_.load())
                        {
                            // The entry was already closed (retired, or its sockets closed): the
                            // datagrams that still arrive for it until it is erased would each log
                            // a warning, so this is expected and only logged at Debug.
                            NETLIB_DEBUG("process_receive_buffer_complete: WSASend to remote failed on a closed association, error: {}", error);
                        }
                        else
                        {
                            NETLIB_WARNING("process_receive_buffer_complete: WSASend to remote failed with error: {}", error);
                        }
                        // A synchronously-failed post yields no IOCP completion, so
                        // process_send_buffer_complete() will never run to release this heap
                        // io_context. It holds a strong shared_from_this() reference, so leaving it
                        // would pin this socket alive forever (defeating release_self_reference()).
                        // Release it by hand, exactly as the completion path does.
                        socks5_udp_per_io_context<T>::release_io_context(io_context_send_to_remote);
                        // Close connection to remote peer in case of error
                        close_client();
                    }
                    else
                    {
                        NETLIB_DEBUG("process_receive_buffer_complete: WSASend to remote initiated successfully");
                    }
                }
                else
                {
                    NETLIB_ERROR("process_receive_buffer_complete: Failed to allocate I/O context for remote send, freeing packet");
                    packet_pool_->free(std::move(io_context->wsa_buf));
                }
            }
            else
            {
                NETLIB_DEBUG("process_receive_buffer_complete: {}:{} received data from remote socket: {} bytes",
                    remote_peer_address_, remote_peer_port_, io_size);

                NETLIB_DEBUG("process_receive_buffer_complete: Allocating I/O context for local send operation");

                // A zero-length datagram from the remote SOCKS5 relay must not be forwarded:
                // allocate_io_context() only allocates a packet buffer when size != 0, so with
                // io_size == 0 it returns a context whose wsa_buf is null and the send path
                // below would dereference it (wsa_buf->len / memmove) and crash the process.
                // remote_socket_ is connect()'d to the relay endpoint, so a malicious/malformed
                // server (or a spoofed 0-byte datagram from that address) can reach this path.
                // Skip the local send for empty datagrams and just re-arm the remote receive.
                if (io_size > 0)
                {
                // Use shared_from_this() to get shared_ptr
                if (auto* io_context_send_to_local = socks5_udp_per_io_context<T>::allocate_io_context(
                    proxy_io_operation::relay_io_write, this->shared_from_this(), true, io_size);
                    io_context_send_to_local)
                {
                    NETLIB_DEBUG("process_receive_buffer_complete: I/O context allocated, preparing data for local send");

                    io_context_send_to_local->wsa_buf->len = io_size;
                    memmove(io_context_send_to_local->wsa_buf->buf, from_remote_to_local_buffer_.data(), io_size);

                    NETLIB_DEBUG("process_receive_buffer_complete: {}:{} sending {} bytes to local socket",
                        remote_peer_address_, remote_peer_port_, io_size);

                    if (post_sendto(
                        local_socket_,
                        io_context_send_to_local->wsa_buf.get(),
                        io_context_send_to_local,
                        reinterpret_cast<sockaddr*>(&local_address_sa_),
                        (address_type_t::af_type == AF_INET) ? sizeof(sockaddr_in) : sizeof(sockaddr_in6)) == SOCKET_ERROR)
                    {
                        const auto error = WSAGetLastError();
                        NETLIB_WARNING("process_receive_buffer_complete: WSASendTo to local failed with error: {}", error);
                        // A synchronously-failed post yields no IOCP completion, so
                        // process_send_buffer_complete() will never run to release this heap
                        // io_context. It holds a strong shared_from_this() reference, so leaving it
                        // would pin this socket alive forever (defeating release_self_reference()).
                        // Release it by hand, exactly as the completion path does.
                        socks5_udp_per_io_context<T>::release_io_context(io_context_send_to_local);
                        // Close connection to remote peer in case of error
                        close_client();
                    }
                    else
                    {
                        NETLIB_DEBUG("process_receive_buffer_complete: WSASendTo to local initiated successfully");
                    }
                }
                else
                {
                    NETLIB_ERROR("process_receive_buffer_complete: Failed to allocate I/O context for local send");
                }
                } // if (io_size > 0): empty relay datagrams fall straight through to the re-arm

                NETLIB_DEBUG("process_receive_buffer_complete: Initiating new receive operation on remote socket");

                DWORD flags = 0;

                io_posted();
                auto ret = WSARecv(remote_socket_, &remote_recv_buf_, 1,
                    nullptr, &flags, &io_context_recv_from_remote_, nullptr);

                if (const auto wsa_error = WSAGetLastError(); ret == SOCKET_ERROR && (ERROR_IO_PENDING != wsa_error))
                {
                    io_completed();
                    NETLIB_WARNING("process_receive_buffer_complete: WSARecv on remote socket failed with error: {}", wsa_error);
                    close_client();
                }
                else if (ret == SOCKET_ERROR && wsa_error == ERROR_IO_PENDING)
                {
                    NETLIB_DEBUG("process_receive_buffer_complete: WSARecv on remote socket initiated successfully (pending)");
                }
                else
                {
                    NETLIB_DEBUG("process_receive_buffer_complete: WSARecv on remote socket completed immediately");
                }
            }

            NETLIB_DEBUG("process_receive_buffer_complete: Completed processing {} bytes from {} socket",
                io_size, io_context->is_local ? "local" : "remote");
        }

        /**
         * @brief Handles completion of a send operation on the data relay path.
         *
         * This method is called when an asynchronous send operation to either the local or remote socket completes.
         * It logs the completion event (including the direction and number of bytes sent) at debug level.
         * After logging, it releases the per-I/O context and any associated packet buffer to the pool.
         *
         * @param io_size   Number of bytes sent.
         * @param io_context Pointer to the per-I/O context structure for the operation.
         */
        void process_send_buffer_complete(const uint32_t io_size, per_io_context_t* io_context)
        {
            if (io_context->is_local == true)
            {
                // Send to local complete
                NETLIB_DEBUG(
                    "process_send_buffer_complete: {}:{} :send data to locally connected socket complete: {}",
                    remote_peer_address_,
                    remote_peer_port_,
                    io_size);
            }
            else
            {
                // Send to remote complete
                NETLIB_DEBUG(
                    "process_send_buffer_complete: {}:{} :send data to remotely connected socket complete: {}",
                    remote_peer_address_,
                    remote_peer_port_,
                    io_size);
            }

            // free completed packet resource
            socks5_udp_per_io_context<T>::release_io_context(io_context);
        }

        /**
         * @brief Handles completion of an injected buffer operation.
         *
         * This static method is called when a buffer injected into the local or remote socket
         * (for testing or special control flows) has completed its send operation.
         * It releases the associated packet buffer back to the pool and deletes the I/O context.
         *
         * @param packet_pool Shared pointer to the packet pool for buffer management.
         * @param context     Pointer to the per-I/O context structure for the operation.
         */
        static void process_inject_buffer_complete(const std::shared_ptr<packet_pool>& packet_pool, per_io_context_t* context)
        {
            if (context->wsa_buf != nullptr)
                packet_pool->free(std::move(context->wsa_buf));

            delete context;
        }

        /**
         * @brief Sends a block of data into the local UDP socket.
         *
         * Allocates a per-I/O context and a packet buffer from the pool, copies the provided data
         * into the buffer, and initiates an asynchronous send operation to the local socket.
         * If allocation or send fails, resources are released and the method returns false.
         *
         * @param data   Pointer to the data buffer to send.
         * @param length Length of the data to send, in bytes.
         * @param type   Type of proxy I/O operation (default: inject_io_write).
         * @return true if the send operation was successfully initiated, false otherwise.
         */
        bool inject_to_local(const char* data, const uint32_t length,
            proxy_io_operation type = proxy_io_operation::inject_io_write)
        {
            NETLIB_DEBUG("inject_to_local: Starting injection of {} bytes (operation type: {}) to {}:{}",
                length, static_cast<int>(type), remote_peer_address_, remote_peer_port_);

            // Validate input parameters
            if (data == nullptr)
            {
                NETLIB_ERROR("inject_to_local: Data pointer is null, cannot inject to {}:{}",
                    remote_peer_address_, remote_peer_port_);
                return false;
            }

            if (length == 0)
            {
                NETLIB_WARNING("inject_to_local: Injection length is 0, skipping operation for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                return true; // Consider this a successful no-op
            }

            if (local_socket_ == static_cast<SOCKET>(INVALID_SOCKET))
            {
                NETLIB_ERROR("inject_to_local: Local socket is invalid (INVALID_SOCKET) for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                return false;
            }

            NETLIB_DEBUG("inject_to_local: Allocating per-I/O context for local socket injection ({}:{})",
                remote_peer_address_, remote_peer_port_);

            auto context = new(std::nothrow) per_io_context_t{ type, this->shared_from_this(), true };

            if (context == nullptr)
            {
                NETLIB_ERROR("inject_to_local: Failed to allocate per-I/O context for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                return false;
            }

            NETLIB_DEBUG("inject_to_local: Allocating packet buffer of {} bytes from pool for {}:{}",
                length, remote_peer_address_, remote_peer_port_);

            context->wsa_buf = packet_pool_->allocate(length);

            if (!context->wsa_buf)
            {
                NETLIB_ERROR("inject_to_local: Failed to allocate packet buffer of {} bytes for {}:{}",
                    length, remote_peer_address_, remote_peer_port_);
                delete context;
                return false;
            }

            NETLIB_DEBUG("inject_to_local: Packet buffer allocated successfully, copying {} bytes for {}:{}",
                length, remote_peer_address_, remote_peer_port_);

            memmove(context->wsa_buf->buf, data, length);
            context->wsa_buf->len = length;

            NETLIB_DEBUG("inject_to_local: Initiating WSASend to local socket {} with {} bytes for {}:{}",
                static_cast<int>(local_socket_), length, remote_peer_address_, remote_peer_port_);

            if (post_send(local_socket_, context->wsa_buf.get(), context) == SOCKET_ERROR)
            {
                const auto error = WSAGetLastError();
                NETLIB_WARNING("inject_to_local: WSASend failed with error: {} for {}:{}",
                    error, remote_peer_address_, remote_peer_port_);

                // Clean up allocated resources
                packet_pool_->free(std::move(context->wsa_buf));
                delete context;
                return false;
            }

            NETLIB_DEBUG("inject_to_local: WSASend initiated successfully for {} bytes to {}:{}",
                length, remote_peer_address_, remote_peer_port_);
            NETLIB_DEBUG("inject_to_local: Injection completed, context and buffer will be cleaned up on completion for {}:{}",
                remote_peer_address_, remote_peer_port_);

            return true;
        }

        /**
         * @brief Sends a block of data into the remote UDP socket (SOCKS5 proxy).
         *
         * Allocates a per-I/O context and a packet buffer from the pool, copies the provided data
         * into the buffer, and initiates an asynchronous send operation to the remote socket.
         * If allocation or send fails, resources are released and the method returns false.
         * If the send fails, the client connection is closed.
         *
         * @param data   Pointer to the data buffer to send.
         * @param length Length of the data to send, in bytes.
         * @param type   Type of proxy I/O operation (default: inject_io_write).
         * @return true if the send operation was successfully initiated, false otherwise.
         */
        bool inject_to_remote(const char* data, const uint32_t length,
            proxy_io_operation type = proxy_io_operation::inject_io_write)
        {
            NETLIB_DEBUG("inject_to_remote: Starting injection of {} bytes (operation type: {}) to {}:{}",
                length, static_cast<int>(type), remote_peer_address_, remote_peer_port_);

            // Validate input parameters
            if (data == nullptr)
            {
                NETLIB_ERROR("inject_to_remote: Data pointer is null, cannot inject to {}:{}",
                    remote_peer_address_, remote_peer_port_);
                return false;
            }

            if (length == 0)
            {
                NETLIB_WARNING("inject_to_remote: Injection length is 0, skipping operation for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                return true; // Consider this a successful no-op
            }

            if (remote_socket_ == static_cast<SOCKET>(INVALID_SOCKET))
            {
                NETLIB_ERROR("inject_to_remote: Remote socket is invalid (INVALID_SOCKET) for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                return false;
            }

            NETLIB_DEBUG("inject_to_remote: Allocating per-I/O context for remote socket injection ({}:{})",
                remote_peer_address_, remote_peer_port_);

            auto context = new(std::nothrow) per_io_context_t{ type, this->shared_from_this(), false };

            if (context == nullptr)
            {
                NETLIB_ERROR("inject_to_remote: Failed to allocate per-I/O context for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                return false;
            }

            NETLIB_DEBUG("inject_to_remote: Allocating packet buffer of {} bytes from pool for {}:{}",
                length, remote_peer_address_, remote_peer_port_);

            context->wsa_buf = packet_pool_->allocate(length);

            if (!context->wsa_buf)
            {
                NETLIB_ERROR("inject_to_remote: Failed to allocate packet buffer of {} bytes for {}:{}",
                    length, remote_peer_address_, remote_peer_port_);
                delete context;
                return false;
            }

            NETLIB_DEBUG("inject_to_remote: Packet buffer allocated successfully, copying {} bytes for {}:{}",
                length, remote_peer_address_, remote_peer_port_);

            memmove(context->wsa_buf->buf, data, length);
            context->wsa_buf->len = length;

            NETLIB_DEBUG("inject_to_remote: Initiating WSASend to remote socket {} with {} bytes for {}:{}",
                static_cast<int>(remote_socket_), length, remote_peer_address_, remote_peer_port_);

            if (post_send(remote_socket_, context->wsa_buf.get(), context) == SOCKET_ERROR)
            {
                const auto error = WSAGetLastError();
                NETLIB_WARNING("inject_to_remote: WSASend failed with error: {} for {}:{}",
                    error, remote_peer_address_, remote_peer_port_);

                // Clean up allocated resources
                packet_pool_->free(std::move(context->wsa_buf));
                delete context;

                NETLIB_DEBUG("inject_to_remote: Closing client due to WSASend failure for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                close_client();
                return false;
            }

            NETLIB_DEBUG("inject_to_remote: WSASend initiated successfully for {} bytes to {}:{}",
                length, remote_peer_address_, remote_peer_port_);
            NETLIB_DEBUG("inject_to_remote: Injection completed, context and buffer will be cleaned up on completion for {}:{}",
                remote_peer_address_, remote_peer_port_);

            return true;
        }

    protected:
        /**
          * @brief Performs local-side negotiation for the SOCKS5 UDP proxy session.
          *
          * This method is intended to be overridden in derived classes to implement
          * protocol-specific negotiation logic for the local socket. By default, it
          * returns true, indicating that no negotiation is required or that negotiation
          * completes immediately.
          *
          * @return true if local negotiation is complete or not required, false otherwise.
          */
        static bool local_negotiate()
        {
            return true;
        }

        /**
         * @brief Performs remote-side negotiation for the SOCKS5 UDP proxy session.
         *
         * This method is intended to be overridden in derived classes to implement
         * protocol-specific negotiation logic for the remote socket. By default, it
         * returns true, indicating that no negotiation is required or that negotiation
         * completes immediately.
         *
         * @return true if remote negotiation is complete or not required, false otherwise.
         */
        static bool remote_negotiate()
        {
            return true;
        }

        /**
         * @brief Starts the asynchronous data relay from the remote UDP socket.
         *
         * Initiates an asynchronous receive operation on the remote socket to begin
         * relaying data between the local and remote endpoints. If the operation
         * cannot be started, the client is closed and the method returns false.
         *
         * @return true if the data relay was successfully started, false otherwise.
         */
        bool start_data_relay()
        {
            NETLIB_DEBUG("start_data_relay: Starting UDP data relay initialization for {}:{}",
                remote_peer_address_, remote_peer_port_);

            if (remote_socket_ == static_cast<SOCKET>(INVALID_SOCKET))
            {
                NETLIB_ERROR("start_data_relay: Remote socket is invalid (INVALID_SOCKET) for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                close_client();
                return false;
            }

            NETLIB_DEBUG("start_data_relay: Initiating WSARecv on remote socket {} for {}:{}",
                static_cast<int>(remote_socket_), remote_peer_address_, remote_peer_port_);

            DWORD flags = 0;

            io_posted();
            auto ret = WSARecv(remote_socket_, &remote_recv_buf_, 1,
                nullptr, &flags, &io_context_recv_from_remote_, nullptr);

            if (const auto wsa_error = WSAGetLastError(); ret == SOCKET_ERROR && (ERROR_IO_PENDING != wsa_error))
            {
                io_completed();
                NETLIB_WARNING("start_data_relay: WSARecv on remote socket failed with error: {} for {}:{}",
                    wsa_error, remote_peer_address_, remote_peer_port_);

                NETLIB_DEBUG("start_data_relay: Closing client due to WSARecv failure for {}:{}",
                    remote_peer_address_, remote_peer_port_);
                close_client();
                return false;
            }
            else if (ret == SOCKET_ERROR && wsa_error == ERROR_IO_PENDING)
            {
                NETLIB_DEBUG("start_data_relay: Remote WSARecv initiated successfully (pending) for {}:{}",
                    remote_peer_address_, remote_peer_port_);
            }
            else
            {
                NETLIB_DEBUG("start_data_relay: Remote WSARecv completed immediately for {}:{}",
                    remote_peer_address_, remote_peer_port_);
            }

            NETLIB_DEBUG("start_data_relay: UDP data relay successfully initialized for {}:{}",
                remote_peer_address_, remote_peer_port_);

            return true;
        }
    };
}
