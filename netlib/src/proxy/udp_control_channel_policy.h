#pragma once

// Decides whether the TCP control connection of a SOCKS5 UDP association counts as closed.
//
// A UDP association lasts as long as the TCP connection that carried UDP ASSOCIATE (RFC 1928),
// but servers differ in what they do with that connection afterwards. Some (Xray-core on a
// plain TCP transport) half-close it, sending FIN, while keeping the UDP relay working; reading
// EOF from them says nothing about the relay. Over TLS the situation is different: after the
// handshake and ASSOCIATE nothing more is expected on the connection, so any readable record
// (the encrypted close_notify, for example) or EOF means the proxy ended the session.
//
//   plain TCP  data or EOF: still open.  Only a reset or another hard socket error ends the
//              association (otherwise the idle timeout does).
//   TLS        data, EOF, or a hard socket error: closed.
//
// The function takes the outcome of a zero-timeout select() and MSG_PEEK recv() on the socket,
// so it has no Windows dependency and is tested without a socket (see
// netlib/test/proxy/udp_control_channel_test.cpp). socks5_udp_proxy_socket.h performs the calls.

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

    /**
     * @brief Whether the control connection counts as closed, so the association must be retired.
     */
    [[nodiscard]] constexpr bool is_control_channel_closed(const control_channel_transport transport,
        const control_channel_probe& probe) noexcept
    {
        if (probe.kind == control_channel_probe_kind::quiet)
            return false;

        if (probe.kind == control_channel_probe_kind::data || probe.kind == control_channel_probe_kind::eof)
            return transport == control_channel_transport::tls;

        if (probe.kind == control_channel_probe_kind::recv_failed)
            return !is_transient_control_error(probe.error);

        // select_failed: only an interruption is retried on the next pass.
        return probe.error != control_error_interrupted;
    }
}
