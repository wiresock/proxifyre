// When the TCP control connection of a SOCKS5 UDP association counts as closed
// (udp_control_channel_policy.h).
//
// Over TLS the session ends with the control connection, so any readable record (the encrypted
// close_notify), EOF or hard error retires the association at once. On a plain TCP transport a
// server may half-close the control connection (FIN) and keep relaying: the FIN is remembered, and
// the association is retired only when no datagram has been received from the relay for
// control_eof_grace after the FIN, or after the last such datagram. A reset before any FIN retires
// it at once; a reset after a FIN follows the same grace rule.
//
// The header has no Windows dependencies, so this file also builds outside the Windows test
// project (see netlib/test/portable/run-portable-tests.sh).

#include "pch.h"
#include "../../src/proxy/udp_control_channel_policy.h"

#include <chrono>
#include <optional>

namespace
{
    using proxy::control_channel_probe;
    using proxy::control_channel_probe_kind;
    using proxy::control_channel_state;
    using proxy::control_channel_transport;
    using proxy::is_control_channel_closed;
    using namespace std::chrono_literals;

    using clock = std::chrono::steady_clock;
    using time_point = clock::time_point;

    // Winsock error codes (winerror.h values, spelled out so the test needs no Winsock).
    constexpr int wsaeintr = 10004;
    constexpr int wsaewouldblock = 10035;
    constexpr int wsaenetreset = 10052;
    constexpr int wsaeconnaborted = 10053;
    constexpr int wsaeconnreset = 10054;
    constexpr int wsaetimedout = 10060;
    constexpr int wsaenotsock = 10038;

    constexpr control_channel_probe quiet{};
    constexpr control_channel_probe data{ control_channel_probe_kind::data, 0 };
    constexpr control_channel_probe peer_eof{ control_channel_probe_kind::eof, 0 };

    constexpr control_channel_probe recv_error(const int error)
    {
        return { control_channel_probe_kind::recv_failed, error };
    }

    constexpr control_channel_probe select_error(const int error)
    {
        return { control_channel_probe_kind::select_failed, error };
    }

    constexpr auto plain = control_channel_transport::plain_tcp;
    constexpr auto tls = control_channel_transport::tls;

    const time_point t0{};

    /// One association's control-channel bookkeeping and the datagrams its relay delivered.
    struct association
    {
        control_channel_transport transport;
        control_channel_state state{};
        std::optional<time_point> last_relay{};

        bool poll(const control_channel_probe& probe, const time_point now)
        {
            return is_control_channel_closed(transport, probe, state, last_relay, now);
        }

        void relay_datagram(const time_point now) { last_relay = now; }

        /// A completed receive, as the socket's completion handler reports it: it came from the
        /// relay (not from the local client) and has this size. Only a non-empty datagram from the
        /// relay is a sign of life, through the same filter the callers use.
        void received(const bool from_relay, const std::size_t size, const time_point now)
        {
            if (proxy::is_relay_datagram_sign_of_life(from_relay, size))
                last_relay = now;
        }

        /// Datagrams the application sends to the relay.
        void outbound(const time_point now) { received(false, 100, now); }
    };
}

TEST(UdpControlChannel, AnIdleControlConnectionIsOpenOnBothTransports)
{
    association a{ plain }, b{ tls };
    EXPECT_FALSE(a.poll(quiet, t0));
    EXPECT_FALSE(b.poll(quiet, t0 + 1h));
}

TEST(UdpControlChannel, TlsStaysStrict)
{
    for (const auto& probe : { peer_eof, data })
    {
        association a{ tls };
        a.relay_datagram(t0); // even a relay that keeps answering does not save a TLS association
        EXPECT_TRUE(a.poll(probe, t0));
    }
    association r{ tls };
    EXPECT_TRUE(r.poll(recv_error(wsaeconnreset), t0));
}

TEST(UdpControlChannel, AFinOnPlainTcpStartsTheGraceAndRetiresWhenTheRelayStaysSilent)
{
    association a{ plain };
    EXPECT_FALSE(a.poll(peer_eof, t0));
    EXPECT_FALSE(a.poll(peer_eof, t0 + 4s));
    EXPECT_TRUE(a.poll(peer_eof, t0 + 5s)) << "grace over, nothing received from the relay";
}

TEST(UdpControlChannel, ReadableDataOnPlainTcpIsTreatedLikeAFin)
{
    association a{ plain };
    EXPECT_FALSE(a.poll(data, t0));
    EXPECT_TRUE(a.poll(quiet, t0 + 5s));
}

TEST(UdpControlChannel, RelayDatagramsAfterTheFinKeepTheAssociation)
{
    // The Xray-like case: the control connection is half-closed, the relay keeps working.
    association a{ plain };
    EXPECT_FALSE(a.poll(peer_eof, t0));
    for (int second = 1; second <= 60; ++second)
    {
        a.relay_datagram(t0 + std::chrono::seconds(second));
        EXPECT_FALSE(a.poll(peer_eof, t0 + std::chrono::seconds(second))) << second;
    }
    // The relay goes silent: retired a grace after its last datagram.
    EXPECT_FALSE(a.poll(peer_eof, t0 + 64s));
    EXPECT_TRUE(a.poll(peer_eof, t0 + 65s));
}

TEST(UdpControlChannel, ADatagramReceivedBeforeTheFinDoesNotExtendTheGrace)
{
    // The last relay datagram came 10 s before the FIN, so the grace must start at the FIN: the
    // association is not retired on the scan that sees the FIN, nor 4 s later, and is retired
    // once the grace has run out. (If the grace were counted from the older datagram, a flow that
    // was quiet for 5 s or more before the FIN would be retired at once, the original freeze.)
    association a{ plain };
    a.relay_datagram(t0 - 10s);
    EXPECT_FALSE(a.poll(peer_eof, t0));
    EXPECT_FALSE(a.poll(quiet, t0 + 4s));
    EXPECT_TRUE(a.poll(quiet, t0 + 5s));
}

TEST(UdpControlChannel, TheGraceIsCountedFromTheFirstFinOnly)
{
    association a{ plain };
    EXPECT_FALSE(a.poll(peer_eof, t0));
    EXPECT_FALSE(a.poll(peer_eof, t0 + 3s)); // still readable: not a new FIN
    EXPECT_TRUE(a.poll(peer_eof, t0 + 5s));
}

TEST(UdpControlChannel, AResetBeforeAnyFinRetiresAPlainAssociationAtOnce)
{
    for (const int error : { wsaeconnreset, wsaeconnaborted, wsaenetreset, wsaenotsock })
    {
        association a{ plain };
        a.relay_datagram(t0); // traffic does not matter before a FIN
        EXPECT_TRUE(a.poll(recv_error(error), t0)) << error;
    }
    association s{ plain };
    EXPECT_TRUE(s.poll(select_error(wsaenotsock), t0));
}

TEST(UdpControlChannel, AResetAfterAFinFollowsTheGraceRule)
{
    // A keepalive probe finds a fully closed connection: the relay still answers, so keep it.
    association a{ plain };
    EXPECT_FALSE(a.poll(peer_eof, t0));
    a.relay_datagram(t0 + 30s);
    EXPECT_FALSE(a.poll(recv_error(wsaeconnreset), t0 + 31s));
    EXPECT_FALSE(a.poll(recv_error(wsaeconnreset), t0 + 34s));
    EXPECT_TRUE(a.poll(recv_error(wsaeconnreset), t0 + 35s)) << "relay silent for the grace period";
}

TEST(UdpControlChannel, InterruptedAndWouldBlockChangeNothing)
{
    for (const int error : { wsaeintr, wsaewouldblock })
    {
        association a{ plain }, b{ tls };
        EXPECT_FALSE(a.poll(recv_error(error), t0)) << error;
        EXPECT_FALSE(b.poll(recv_error(error), t0)) << error;
    }
    association a{ plain }, b{ tls };
    EXPECT_FALSE(a.poll(select_error(wsaeintr), t0));
    EXPECT_FALSE(b.poll(select_error(wsaeintr), t0));
}

TEST(UdpControlChannel, ATimedOutConnectionIsAHardErrorBeforeAnyFin)
{
    // recv() runs only after select() reported the socket readable, so WSAETIMEDOUT there is the
    // connection failing (an aborted keepalive), not a receive timeout. Since 2.9.1 this holds for
    // the DNS relay too, which used to ignore WSAETIMEDOUT (the per-port socket never did).
    association tls_association{ tls };
    EXPECT_TRUE(tls_association.poll(recv_error(wsaetimedout), t0));

    association plain_association{ plain };
    plain_association.relay_datagram(t0);
    EXPECT_TRUE(plain_association.poll(recv_error(wsaetimedout), t0));
}

TEST(UdpControlChannel, ATimedOutConnectionAfterAFinFollowsTheGraceRule)
{
    association a{ plain };
    EXPECT_FALSE(a.poll(peer_eof, t0));
    a.relay_datagram(t0 + 10s);
    EXPECT_FALSE(a.poll(recv_error(wsaetimedout), t0 + 12s)) << "the relay still answers";
    EXPECT_TRUE(a.poll(recv_error(wsaetimedout), t0 + 15s));
}

TEST(UdpControlChannel, AKeepaliveFailureEndsAnAssociationThatKeepsSending)
{
    // The black-hole scenario: the control connection died silently, keepalive aborted it, and the
    // application keeps sending (outbound traffic is not a sign of life). Every scan reports the
    // timeout, and the association must go at the first scan.
    association a{ plain };
    for (int scan = 0; scan < 3; ++scan)
    {
        a.outbound(t0 + std::chrono::seconds(scan));
        EXPECT_FALSE(a.poll(quiet, t0 + std::chrono::seconds(scan)));
    }
    for (int second = 60; second <= 110; second += 10)
        a.outbound(t0 + std::chrono::seconds(second));
    EXPECT_TRUE(a.poll(recv_error(wsaetimedout), t0 + 110s));
    EXPECT_FALSE(a.last_relay.has_value()) << "outbound datagrams were counted as a sign of life";
}

TEST(UdpControlChannel, ATransientErrorDoesNotStartTheGrace)
{
    association a{ plain };
    EXPECT_FALSE(a.poll(recv_error(wsaewouldblock), t0));
    EXPECT_FALSE(a.state.graceful_close_seen);
    EXPECT_FALSE(a.poll(quiet, t0 + 1h));
}

TEST(UdpControlChannel, AFinAndAResetInOneScanRetireAtOnce)
{
    // The peek reports only the reset, so the FIN is never seen. Documented limit; rare, because
    // the client never writes on the control connection.
    association a{ plain };
    a.relay_datagram(t0);
    EXPECT_TRUE(a.poll(recv_error(wsaeconnreset), t0));
}

TEST(UdpControlChannel, OnlyRelayDatagramsKeepAPostFinAssociation)
{
    // Datagrams sent to the relay are not a sign of life: a flow the relay never answers is
    // retired a grace after the FIN, however much the application sends. The outbound datagrams
    // go through the same filter as the socket's completion handler.
    association a{ plain };
    EXPECT_FALSE(a.poll(peer_eof, t0));
    for (int second = 1; second < 5; ++second)
    {
        a.outbound(t0 + std::chrono::seconds(second));
        EXPECT_FALSE(a.poll(peer_eof, t0 + std::chrono::seconds(second)));
    }
    a.outbound(t0 + 5s);
    EXPECT_TRUE(a.poll(peer_eof, t0 + 5s));

    // An empty datagram from the relay is not a sign of life either; a non-empty one is.
    association b{ plain };
    EXPECT_FALSE(b.poll(peer_eof, t0));
    b.received(true, 0, t0 + 4s);
    EXPECT_TRUE(b.poll(peer_eof, t0 + 5s));
    association c{ plain };
    EXPECT_FALSE(c.poll(peer_eof, t0));
    c.received(true, 40, t0 + 4s);
    EXPECT_FALSE(c.poll(peer_eof, t0 + 8s));
}

TEST(UdpControlChannel, TheErrorCodesMatchWinsock)
{
    EXPECT_EQ(proxy::control_error_interrupted, wsaeintr);
    EXPECT_EQ(proxy::control_error_would_block, wsaewouldblock);
    EXPECT_EQ(proxy::control_error_timed_out, wsaetimedout);
    EXPECT_EQ(proxy::control_eof_grace, 5s);
}


// --- Wiring: raw select()/recv() results to a probe, the TLS/plain choice, the relay-datagram filter ---

namespace
{
    constexpr int socket_error = -1;  // SOCKET_ERROR

    control_channel_probe probe_of(const int select_result, const int select_error = 0,
        const int recv_result = 0, const int recv_error = 0)
    {
        return proxy::make_control_channel_probe(select_result, select_error, recv_result, recv_error);
    }
}

TEST(UdpControlChannelWiring, SelectResultsMapToTheProbe)
{
    EXPECT_EQ(probe_of(0).kind, control_channel_probe_kind::quiet);
    EXPECT_EQ(probe_of(1, 0, 1).kind, control_channel_probe_kind::data);
    EXPECT_EQ(probe_of(3, 0, 7).kind, control_channel_probe_kind::data) << "any positive recv count is data";
    EXPECT_EQ(probe_of(1, 0, 0).kind, control_channel_probe_kind::eof);

    const auto failed_select = probe_of(socket_error, wsaenotsock, 5, wsaeconnreset);
    EXPECT_EQ(failed_select.kind, control_channel_probe_kind::select_failed);
    EXPECT_EQ(failed_select.error, wsaenotsock) << "the select error, not the recv error";

    const auto failed_recv = probe_of(1, wsaenotsock, socket_error, wsaeconnreset);
    EXPECT_EQ(failed_recv.kind, control_channel_probe_kind::recv_failed);
    EXPECT_EQ(failed_recv.error, wsaeconnreset) << "the recv error, not the select error";
}

TEST(UdpControlChannelWiring, TheProbeDrivesTheDecision)
{
    // End to end from raw results: a FIN seen by the poll starts the grace on plain TCP...
    association plain_association{ plain };
    EXPECT_FALSE(plain_association.poll(probe_of(1, 0, 0), t0));
    EXPECT_TRUE(plain_association.state.graceful_close_seen);
    EXPECT_TRUE(plain_association.poll(probe_of(1, 0, 0), t0 + 5s));

    // ...and ends a TLS association at once.
    association tls_association{ tls };
    EXPECT_TRUE(tls_association.poll(probe_of(1, 0, 0), t0));

    // A reset from recv() is a hard error before any FIN; a timeout of select() is quiet.
    association reset_association{ plain };
    EXPECT_TRUE(reset_association.poll(probe_of(1, 0, socket_error, wsaeconnreset), t0));
    association quiet_association{ plain };
    EXPECT_FALSE(quiet_association.poll(probe_of(0, 0, socket_error, wsaeconnreset), t0))
        << "recv() was not called, so its result is ignored";
}

TEST(UdpControlChannelWiring, TheTransportIsTlsOnlyWhenTheUpstreamUsesTls)
{
    EXPECT_EQ(proxy::control_channel_transport_of(true), tls);
    EXPECT_EQ(proxy::control_channel_transport_of(false), plain);

    // With the chosen transport, a FIN is strict on TLS and starts the grace on plain TCP.
    association tls_association{ proxy::control_channel_transport_of(true) };
    association plain_association{ proxy::control_channel_transport_of(false) };
    EXPECT_TRUE(tls_association.poll(probe_of(1, 0, 0), t0));
    EXPECT_FALSE(plain_association.poll(probe_of(1, 0, 0), t0));
}

TEST(UdpControlChannelWiring, OnlyANonEmptyDatagramFromTheRelayIsASignOfLife)
{
    EXPECT_TRUE(proxy::is_relay_datagram_sign_of_life(true, 1));
    EXPECT_TRUE(proxy::is_relay_datagram_sign_of_life(true, 1500));
    EXPECT_FALSE(proxy::is_relay_datagram_sign_of_life(true, 0)) << "an empty datagram";
    EXPECT_FALSE(proxy::is_relay_datagram_sign_of_life(false, 100)) << "sent by the application";
    EXPECT_FALSE(proxy::is_relay_datagram_sign_of_life(false, 0));
}
