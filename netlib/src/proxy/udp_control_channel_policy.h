#pragma once

#include <chrono>
#include <cstddef>
#include <optional>

// Decides whether the TCP control connection of a SOCKS5 UDP association counts as closed.
//
// A UDP association lasts as long as the TCP connection that carried UDP ASSOCIATE (RFC 1928),
// but servers differ in what they do with that connection afterwards. Some servers on a
// plain TCP transport half-close it, sending FIN, while keeping the UDP relay working; reading
// EOF from them says nothing about the relay. Over TLS the situation is different: after the
// handshake and ASSOCIATE nothing more is expected on the connection, so any readable record
// (the encrypted close_notify, for example) or EOF means the proxy ended the session.
//
//   plain TCP  FIN: remembered, not a close by itself. The association is retired when no datagram
//              has been received from the relay for control_eof_grace after the FIN (or after the
//              last such datagram). A reset before any FIN retires it at once.
//   TLS        data, EOF, or a hard socket error: closed at once.

namespace proxy
{
    /// How the control connection reaches the SOCKS5 proxy.
    enum class control_channel_transport
    {
        plain_tcp,
        tls
    };

    /// What polling the control socket found.
    enum class control_channel_probe_kind
    {
        quiet,          ///< select(): nothing to read
        select_failed,  ///< select() failed; the error is in control_channel_probe::error
        data,           ///< readable, and recv(MSG_PEEK) returned at least one byte
        eof,            ///< readable, and recv(MSG_PEEK) returned 0: the peer sent FIN
        recv_failed     ///< readable, and recv(MSG_PEEK) failed; the error is in control_channel_probe::error
    };

    struct control_channel_probe
    {
        control_channel_probe_kind kind{ control_channel_probe_kind::quiet };
        int error{ 0 };  ///< WSAGetLastError() for select_failed and recv_failed
    };

    /**
     * @brief The transport of a control connection, from the upstream option that selects TLS.
     *
     * Both callers (the per-port UDP sockets and the DNS relay) go through this function, so they
     * cannot disagree on what "TLS" means for the control connection.
     */
    [[nodiscard]] constexpr control_channel_transport control_channel_transport_of(const bool upstream_is_tls) noexcept
    {
        return upstream_is_tls ? control_channel_transport::tls : control_channel_transport::plain_tcp;
    }

    /**
     * @brief Builds the probe from the raw results of the poll.
     *
     * @param select_result What select() returned: 0 when nothing is readable, a positive count
     *        when the socket is readable, a negative value (SOCKET_ERROR) when it failed.
     * @param select_error  WSAGetLastError() after a failed select().
     * @param recv_result   What recv(MSG_PEEK) returned when the socket was readable: 0 for EOF,
     *        a positive count for data, negative (SOCKET_ERROR) on failure.
     * @param recv_error    WSAGetLastError() after a failed recv().
     */
    [[nodiscard]] constexpr control_channel_probe make_control_channel_probe(
        const int select_result, const int select_error, const int recv_result, const int recv_error) noexcept
    {
        if (select_result < 0)
            return { control_channel_probe_kind::select_failed, select_error };
        if (select_result == 0)
            return { control_channel_probe_kind::quiet, 0 };
        if (recv_result < 0)
            return { control_channel_probe_kind::recv_failed, recv_error };
        return { recv_result == 0 ? control_channel_probe_kind::eof : control_channel_probe_kind::data, 0 };
    }

    /**
     * @brief Whether a completed receive is a sign that the relay is alive (the post-FIN grace rule).
     *
     * Only a datagram received from the relay counts: what the application sends to the relay says
     * nothing about the relay. An empty (zero-length) datagram does not count either: it cannot
     * carry a SOCKS5 UDP header, so it is not relayed traffic (it can also be spoofed). Both
     * callers apply this rule.
     */
    [[nodiscard]] constexpr bool is_relay_datagram_sign_of_life(
        const bool received_from_relay, const std::size_t datagram_size) noexcept
    {
        return received_from_relay && datagram_size > 0;
    }

    /// Winsock error codes the policy distinguishes (WSAEINTR, WSAEWOULDBLOCK).
    inline constexpr int control_error_interrupted = 10004;
    inline constexpr int control_error_would_block = 10035;

    /**
     * @brief Whether a socket error leaves the connection usable: the call was interrupted or has
     *        nothing to deliver yet. Every other error (a reset, an abort, a lost network, an
     *        invalid socket) is a hard error.
     */
    [[nodiscard]] constexpr bool is_transient_control_error(const int error) noexcept
    {
        return error == control_error_interrupted || error == control_error_would_block;
    }

    /// Winsock WSAETIMEDOUT. Not transient here: the control socket is polled with a zero-timeout
    /// select() and recv() only runs once it reports the socket readable, so the call cannot wait
    /// and SO_RCVTIMEO (5 s on this socket) cannot expire. A WSAETIMEDOUT at that point is the
    /// connection itself having failed, typically an aborted keepalive or retransmission timeout.
    inline constexpr int control_error_timed_out = 10060;

    /**
     * @brief What one poll of the control connection says about it.
     */
    enum class control_channel_observation
    {
        quiet,      ///< nothing to read: no change
        graceful,   ///< readable data, or EOF: the peer closed its sending side (FIN) or sent something
        reset,      ///< a hard socket error: reset, abort, lost network, invalid socket
        transient   ///< interrupted or would block: no change
    };

    [[nodiscard]] constexpr control_channel_observation observe_control_channel(
        const control_channel_probe& probe) noexcept
    {
        switch (probe.kind)
        {
        case control_channel_probe_kind::quiet:
            return control_channel_observation::quiet;
        case control_channel_probe_kind::data:
        case control_channel_probe_kind::eof:
            return control_channel_observation::graceful;
        case control_channel_probe_kind::recv_failed:
            return is_transient_control_error(probe.error)
                ? control_channel_observation::transient
                : control_channel_observation::reset;
        case control_channel_probe_kind::select_failed:
            // select() is not documented to fail with WSAEWOULDBLOCK; only an interruption is retried.
            return probe.error == control_error_interrupted
                ? control_channel_observation::transient
                : control_channel_observation::reset;
        }
        return control_channel_observation::reset;
    }

    /// How long after the control connection's FIN a plain TCP association is kept while no
    /// datagram arrives from the relay (and how long after the last one that did).
    inline constexpr std::chrono::seconds control_eof_grace{ 5 };

    /**
     * @brief What is remembered about one control connection between polls.
     *
     * One per association, owned by the caller. Not thread-safe: the caller polls from one thread.
     */
    struct control_channel_state
    {
        bool graceful_close_seen{ false };  ///< a FIN (or data) was read on a plain TCP control connection
        std::chrono::steady_clock::time_point graceful_close_at{};
    };

    /**
     * @brief Whether the UDP association must be retired, from the transport, this poll's result,
     *        and when a datagram was last received from the relay.
     *
     * TLS: unchanged and strict. Readable data (the encrypted close_notify), EOF, or a hard socket
     * error retires the association at once.
     *
     * Plain TCP: a server may half-close the control connection (FIN) and keep relaying, so a FIN is
     * not a close by itself. It is remembered (the first time it is seen). From then on the
     * association is retired only when no datagram has been received from the relay for
     * control_eof_grace after the FIN, or after the last such datagram when one came later. A reset
     * before any FIN retires it at once; a reset after a FIN follows the same grace rule, so a
     * keepalive probe that finds a fully closed connection does not tear down a relay that still
     * answers. Transient errors and a quiet connection change nothing (before a FIN).
     *
     * Limits: only datagrams received from the relay refresh the grace, so a flow the relay never
     * answers (one-way RTP, syslog) or answers less often than control_eof_grace is re-associated
     * repeatedly after a FIN. For a per-port association the entry is only armed for removal by the
     * scan that decides to retire it (its sockets are closed then) and is erased by the next scan,
     * about 1 s later, while datagrams that arrive meanwhile go to the closed socket and are
     * dropped; so from the FIN to the erase is about control_eof_grace plus up to two scan
     * intervals, 6-7 s, plus the new handshake. A FIN and a reset that arrive within
     * one scan are seen as a reset only, so the association is retired at once (the client never
     * writes on the control connection, which makes this rare, and the cost is one re-association).
     *
     * @param last_relay_datagram When a datagram was last received from the relay (not sent to it);
     *        none when none was received since the association opened.
     */
    [[nodiscard]] inline bool is_control_channel_closed(const control_channel_transport transport,
        const control_channel_probe& probe, control_channel_state& state,
        const std::optional<std::chrono::steady_clock::time_point> last_relay_datagram,
        const std::chrono::steady_clock::time_point now) noexcept
    {
        const auto observation = observe_control_channel(probe);

        if (transport == control_channel_transport::tls)
        {
            return observation == control_channel_observation::graceful ||
                observation == control_channel_observation::reset;
        }

        if (observation == control_channel_observation::graceful && !state.graceful_close_seen)
        {
            state.graceful_close_seen = true;
            state.graceful_close_at = now;
        }

        if (!state.graceful_close_seen)
            return observation == control_channel_observation::reset;

        auto reference = state.graceful_close_at;
        if (last_relay_datagram && *last_relay_datagram > reference)
            reference = *last_relay_datagram;
        return now - reference >= control_eof_grace;
    }
}
