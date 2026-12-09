// When the TCP control connection of a SOCKS5 UDP association counts as closed
// (udp_control_channel_policy.h).
//
// Xray-core on a plain TCP transport half-closes the control connection (FIN) after UDP ASSOCIATE
// and keeps the UDP relay working, so a plain association must survive data and EOF there. Over
// TLS the same signals mean the proxy ended the session (the encrypted close_notify), so the
// strict check stays. A reset or another hard socket error ends either.
//
// The header has no Windows dependencies, so this file also builds outside the Windows test
// project (see netlib/test/portable/run-portable-tests.sh).

#include "pch.h"
#include "../../src/proxy/udp_control_channel_policy.h"

namespace
{
    using proxy::control_channel_probe;
    using proxy::control_channel_probe_kind;
    using proxy::control_channel_transport;
    using proxy::is_control_channel_closed;

    // Winsock error codes (winerror.h values, spelled out so the test needs no Winsock).
    constexpr int wsaeintr = 10004;
    constexpr int wsaewouldblock = 10035;
    constexpr int wsaeconnaborted = 10053;
    constexpr int wsaeconnreset = 10054;
    constexpr int wsaenetreset = 10052;
    constexpr int wsaenotsock = 10038;
    constexpr int wsaenetdown = 10050;
    constexpr int wsaetimedout = 10060;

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
}

TEST(UdpControlChannel, AnIdleControlConnectionIsOpenOnBothTransports)
{
    EXPECT_FALSE(is_control_channel_closed(plain, quiet));
    EXPECT_FALSE(is_control_channel_closed(tls, quiet));
}

TEST(UdpControlChannel, AGracefulEofKeepsAPlainAssociation)
{
    // Xray-core: FIN after ASSOCIATE, UDP relay still working (issue #202).
    EXPECT_FALSE(is_control_channel_closed(plain, peer_eof));
}

TEST(UdpControlChannel, ReadableDataKeepsAPlainAssociation)
{
    EXPECT_FALSE(is_control_channel_closed(plain, data));
}

TEST(UdpControlChannel, EofRetiresATlsAssociation)
{
    EXPECT_TRUE(is_control_channel_closed(tls, peer_eof));
}

TEST(UdpControlChannel, ReadableDataRetiresATlsAssociation)
{
    // The encrypted close_notify is the only thing a TLS proxy sends on an idle control connection.
    EXPECT_TRUE(is_control_channel_closed(tls, data));
}

TEST(UdpControlChannel, AResetRetiresTheAssociationOnBothTransports)
{
    for (const int error : { wsaeconnreset, wsaeconnaborted, wsaenetreset })
    {
        EXPECT_TRUE(is_control_channel_closed(plain, recv_error(error))) << error;
        EXPECT_TRUE(is_control_channel_closed(tls, recv_error(error))) << error;
    }
}

TEST(UdpControlChannel, OtherHardSocketErrorsRetireTheAssociationOnBothTransports)
{
    for (const int error : { wsaenotsock, wsaenetdown, wsaetimedout })
    {
        EXPECT_TRUE(is_control_channel_closed(plain, recv_error(error))) << error;
        EXPECT_TRUE(is_control_channel_closed(tls, recv_error(error))) << error;
    }
}

TEST(UdpControlChannel, ATransientReceiveErrorIsNotAClose)
{
    for (const int error : { wsaeintr, wsaewouldblock })
    {
        EXPECT_FALSE(is_control_channel_closed(plain, recv_error(error))) << error;
        EXPECT_FALSE(is_control_channel_closed(tls, recv_error(error))) << error;
    }
}

TEST(UdpControlChannel, AFailedSelectRetiresTheAssociationUnlessItWasInterrupted)
{
    for (const auto transport : { plain, tls })
    {
        EXPECT_TRUE(is_control_channel_closed(transport, select_error(wsaenotsock)));
        EXPECT_TRUE(is_control_channel_closed(transport, select_error(wsaenetdown)));
        EXPECT_FALSE(is_control_channel_closed(transport, select_error(wsaeintr)));
    }
}

TEST(UdpControlChannel, TheTransientErrorSetMatchesTheWinsockCodes)
{
    EXPECT_EQ(proxy::control_error_interrupted, wsaeintr);
    EXPECT_EQ(proxy::control_error_would_block, wsaewouldblock);
    EXPECT_TRUE(proxy::is_transient_control_error(wsaeintr));
    EXPECT_TRUE(proxy::is_transient_control_error(wsaewouldblock));
    EXPECT_FALSE(proxy::is_transient_control_error(wsaeconnreset));
    EXPECT_FALSE(proxy::is_transient_control_error(0));
}

TEST(UdpControlChannel, ThePolicyIsUsableInConstantExpressions)
{
    static_assert(!is_control_channel_closed(plain, peer_eof));
    static_assert(is_control_channel_closed(tls, peer_eof));
    static_assert(is_control_channel_closed(plain, recv_error(wsaeconnreset)));
    SUCCEED();
}
