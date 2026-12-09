// Routing decisions on owners shared within one captured connection table.
//
// Owners come from process_lookup's production table builds (fake_ownership_source.h); the
// decisions come from the production routing helpers socks_local_router's packet handlers use
// (process_routing_policy.h): route_owner() for the cached exclusion/bypass state and the IPv4
// optional proxy ports, select_proxy_port() and match_owner_to_app() for proxy selection,
// exclusions, family blocking, and limited-mode handling of unresolved owners. The fixture
// supplies only configuration: application patterns, exclusions, and what each proxy offers.
//
// The connections of one (PID, service tag) within one capture share one enrichment, but each
// published connection has its own owner object. Cached routing state is therefore per
// connection: it never reaches another connection of the same process, nor another capture,
// protocol table, address family, or lookup instance.

#include "pch.h"
#include "../iphelper/fake_ownership_source.h"

namespace
{
    using namespace netlib_test::ownership;
    using proxy::owner_family;
    using proxy::owner_transport;
    using proxy::proxy_port_action;
    using proxy::proxy_port_result;

    /// ProxiFyre's own process ID as these tests pass it to the routing rules. The router passes
    /// ::GetCurrentProcessId(), and its own traffic is never routed. The owners here are fakes
    /// with fixed PIDs, so the rules get a fixed "own" PID too: with the test runner's real PID,
    /// any test whose fake PID happened to equal it would see that owner neither proxied nor
    /// excluded. 2 is never a real Windows process ID (they are multiples of 4), and no fake row
    /// uses it except the test of this rule.
    constexpr unsigned long own_process_id = 2;

    /// One configured proxy: transports, destination families, and its local listeners.
    struct proxy_offer
    {
        bool tcp{ true };
        bool udp{ true };
        bool ipv4{ true };
        bool ipv6{ true };
        uint16_t tcp4_port{ 40001 };
        uint16_t udp4_port{ 40002 };
        uint16_t tcp6_port{ 40003 };
        uint16_t udp6_port{ 40004 };
    };

    struct routing_config
    {
        std::multimap<size_t, std::wstring> proxy_to_names;
        std::vector<std::wstring> excluded;
        bool bypass_unresolved{ false };
        std::vector<proxy_offer> proxies;

        [[nodiscard]] proxy::owner_match_rules rules() const
        {
            return { proxy_to_names, excluded, bypass_unresolved, own_process_id };
        }

        template <owner_transport Transport, owner_family Family>
        [[nodiscard]] proxy::proxy_route_target target(const size_t proxy_id) const
        {
            const auto& p = proxies.at(proxy_id);
            constexpr bool tcp = Transport == owner_transport::tcp;
            constexpr bool v4 = Family == owner_family::ipv4;
            const uint16_t port = tcp ? (v4 ? p.tcp4_port : p.tcp6_port) : (v4 ? p.udp4_port : p.udp6_port);
            return { tcp ? p.tcp : p.udp, v4 ? p.ipv4 : p.ipv6,
                port ? std::optional<uint16_t>{ port } : std::nullopt };
        }

        /// The handler's owner decision for one packet of @p owner.
        template <owner_transport Transport, owner_family Family>
        [[nodiscard]] proxy_port_result route(const process_ptr& owner) const
        {
            EXPECT_TRUE(owner);
            if (!owner)
                return {};
            return proxy::route_owner<Transport, Family>(*owner, [&]
            {
                return proxy::select_proxy_port(rules(), *owner,
                    [this](const size_t id) { return target<Transport, Family>(id); });
            });
        }
    };

    constexpr auto tcp = owner_transport::tcp;
    constexpr auto udp = owner_transport::udp;
    constexpr auto ipv4 = owner_family::ipv4;
    constexpr auto ipv6 = owner_family::ipv6;

    void expect_route(const proxy_port_result& r, const proxy_port_action action, const uint16_t port = 0)
    {
        EXPECT_EQ(r.action, action);
        if (action == proxy_port_action::proxy)
            EXPECT_EQ(r.port, port);
    }

    void expect_untouched(const process_ptr& owner)
    {
        ASSERT_TRUE(owner);
        EXPECT_FALSE(owner->excluded);
        EXPECT_FALSE(owner->bypass_tcp);
        EXPECT_FALSE(owner->bypass_udp);
    }

    class OwnerRoutingPolicyTest : public fake_os_fixture
    {
    protected:
        static process_ptr tcp4(lookup_v4& l, const uint16_t port)
        {
            return l.lookup_process_for_tcp<false>(session4("10.0.0.1", port, "10.9.9.9", 443));
        }

        static process_ptr udp4(lookup_v4& l, const uint16_t port)
        {
            return l.lookup_process_for_udp<false>(endpoint4("10.0.0.1", port));
        }

        static process_ptr tcp6(lookup_v6& l, const uint16_t port)
        {
            return l.lookup_process_for_tcp<false>(session6("2001:db8::1", port, "2001:db8::9", 443));
        }

        static process_ptr udp6(lookup_v6& l, const uint16_t port)
        {
            return l.lookup_process_for_udp<false>(endpoint6("2001:db8::1", port));
        }

        /// (pid) owns native TCP/UDP rows of both families on ports [base, base + count).
        void add_everywhere(const DWORD pid, const uint16_t base, const uint16_t count = 10)
        {
            for (uint16_t i = 0; i < count; ++i)
            {
                const auto port = static_cast<uint16_t>(base + i);
                os().tcp4.push_back(tcp4_row(pid, 0, "10.0.0.1", port, "10.9.9.9", 443));
                os().udp4.push_back(udp4_row(pid, 0, "10.0.0.1", port));
                os().tcp6.push_back(tcp6_row(pid, 0, "2001:db8::1", port, "2001:db8::9", 443));
                os().udp6.push_back(udp6_row(pid, 0, "2001:db8::1", port));
            }
        }
    };

    // ------------------------------------------------------------------------------------

    TEST_F(OwnerRoutingPolicyTest, EachConnectionOfAnIdentityCarriesItsOwnDecision)
    {
        os().images[3000] = image(L"APP.EXE");
        os().images[3001] = image(L"OTHER.EXE");
        add_everywhere(3000, 1000, 20);
        add_everywhere(3001, 2000, 20);
        const auto m = mark();
        lookup_v4 l4;
        EXPECT_EQ(os().capture_since(m, table_kind::tcp_v4).owner_lookups, 2) << "one enrichment per identity";

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"APP.EXE");

        const auto app = tcp4(l4, 1000);
        const auto other = tcp4(l4, 2000);
        ASSERT_TRUE(app && other);
        for (uint16_t i = 1; i < 20; ++i)
        {
            SCOPED_TRACE(i);
            expect_same_identity(tcp4(l4, static_cast<uint16_t>(1000 + i)), app);
            expect_same_identity(tcp4(l4, static_cast<uint16_t>(2000 + i)), other);
        }
        for (uint16_t i = 0; i < 10; ++i)
        {
            expect_route(config.route<tcp, ipv4>(tcp4(l4, static_cast<uint16_t>(1000 + i))), proxy_port_action::proxy, 40001);
            expect_route(config.route<tcp, ipv4>(tcp4(l4, static_cast<uint16_t>(2000 + i))), proxy_port_action::none);
        }

        EXPECT_FALSE(app->bypass_tcp);
        EXPECT_TRUE(other->bypass_tcp) << "the unmatched connection bypasses TCP";
        EXPECT_FALSE(other->bypass_udp) << "TCP bypass does not mark UDP";
        expect_untouched(udp4(l4, 2000));
        for (uint16_t i = 10; i < 20; ++i)
            expect_untouched(tcp4(l4, static_cast<uint16_t>(2000 + i))); // not yet routed: no decision cached
    }

    TEST_F(OwnerRoutingPolicyTest, ExclusionIsConfinedToTheExcludedIdentityInItsCapture)
    {
        os().images[3100] = image(L"BLOCKED.EXE");
        os().images[3101] = image(L"APP.EXE");
        add_everywhere(3100, 1000);
        add_everywhere(3101, 2000);
        os().tcp6.push_back(tcp6_row(3100, 0, "::ffff:10.0.0.1", 3000, "::ffff:10.9.9.9", 443)); // mapped
        lookup_v4 l4;
        lookup_v6 l6;

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"");     // catch-all
        config.excluded.push_back(L"BLOCKED");

        const auto blocked = tcp4(l4, 1000);
        expect_route(config.route<tcp, ipv4>(blocked), proxy_port_action::none);
        EXPECT_TRUE(blocked->excluded);
        for (uint16_t i = 1; i < 10; ++i)
            expect_route(config.route<tcp, ipv4>(tcp4(l4, static_cast<uint16_t>(1000 + i))), proxy_port_action::none);

        // The same identity in other captures, protocols, and families has its own owner, whose
        // state is decided when its own traffic is routed.
        const auto blocked_mapped = tcp4(l4, 3000);
        ASSERT_TRUE(blocked_mapped);
        EXPECT_EQ(blocked_mapped->name, L"BLOCKED.EXE");
        for (const auto& owner : { udp4(l4, 1000), blocked_mapped, process_ptr{ tcp6(l6, 1000) }, process_ptr{ udp6(l6, 1000) } })
        {
            EXPECT_NE(owner, blocked);
            expect_untouched(owner);
        }
        expect_route(config.route<udp, ipv4>(udp4(l4, 1000)), proxy_port_action::none);
        expect_route(config.route<tcp, ipv4>(blocked_mapped), proxy_port_action::none);
        expect_route(config.route<tcp, ipv6>(tcp6(l6, 1000)), proxy_port_action::none);

        // Other identities are unaffected.
        for (uint16_t i = 0; i < 10; ++i)
            expect_route(config.route<tcp, ipv4>(tcp4(l4, static_cast<uint16_t>(2000 + i))), proxy_port_action::proxy, 40001);
        EXPECT_FALSE(tcp4(l4, 2000)->excluded);
    }

    TEST_F(OwnerRoutingPolicyTest, TransportBypassStaysWithItsProtocolTable)
    {
        os().images[3200] = image(L"APP.EXE");
        add_everywhere(3200, 1000);
        lookup_v4 l4;
        lookup_v6 l6;

        routing_config config;
        proxy_offer udp_only;
        udp_only.tcp = false;
        config.proxies.push_back(udp_only);
        config.proxy_to_names.emplace(0, L"APP.EXE");

        const auto tcp_owner = tcp4(l4, 1000);
        const auto udp_owner = udp4(l4, 1000);
        ASSERT_NE(tcp_owner, udp_owner);

        for (uint16_t i = 0; i < 10; ++i)
            expect_route(config.route<tcp, ipv4>(tcp4(l4, static_cast<uint16_t>(1000 + i))), proxy_port_action::none);
        EXPECT_TRUE(tcp_owner->bypass_tcp);

        expect_untouched(udp_owner);
        for (uint16_t i = 0; i < 10; ++i)
            expect_route(config.route<udp, ipv4>(udp4(l4, static_cast<uint16_t>(1000 + i))), proxy_port_action::proxy, 40002);
        EXPECT_FALSE(udp_owner->bypass_udp);
        EXPECT_FALSE(udp_owner->bypass_tcp);

        expect_untouched(tcp6(l6, 1000));
        expect_route(config.route<udp, ipv6>(udp6(l6, 1000)), proxy_port_action::proxy, 40004);
    }

    TEST_F(OwnerRoutingPolicyTest, FamilyBlockDropsWithoutCachingState)
    {
        os().images[3300] = image(L"APP.EXE");
        add_everywhere(3300, 1000);
        lookup_v4 l4;
        lookup_v6 l6;

        routing_config config;
        proxy_offer ipv4_only;
        ipv4_only.ipv6 = false;
        config.proxies.push_back(ipv4_only);
        config.proxy_to_names.emplace(0, L"APP.EXE");

        for (int repeat = 0; repeat < 2; ++repeat)
        {
            for (uint16_t i = 0; i < 10; ++i)
            {
                const auto port = static_cast<uint16_t>(1000 + i);
                expect_route(config.route<tcp, ipv6>(tcp6(l6, port)), proxy_port_action::block);
                expect_route(config.route<udp, ipv6>(udp6(l6, port)), proxy_port_action::block);
                expect_route(config.route<tcp, ipv4>(tcp4(l4, port)), proxy_port_action::proxy, 40001);
                expect_route(config.route<udp, ipv4>(udp4(l4, port)), proxy_port_action::proxy, 40002);
            }
        }
        for (const auto& owner : { tcp6(l6, 1000), udp6(l6, 1000), process_ptr{ tcp4(l4, 1000) }, process_ptr{ udp4(l4, 1000) } })
            expect_untouched(owner);
    }

    TEST_F(OwnerRoutingPolicyTest, OptionalProxyPortIsConfinedToItsConnectionsOwnerObject)
    {
        os().images[3400] = image(L"APP.EXE");
        add_everywhere(3400, 1000);
        os().tcp6.push_back(tcp6_row(3400, 0, "::ffff:10.0.0.1", 3000, "::ffff:10.9.9.9", 443)); // mapped
        lookup_v4 l4;
        lookup_v6 l6;

        routing_config config; // no application matches: selection alone is none
        config.proxies.push_back({});

        // Production code does not assign the optional ports; a preassigned one is honored by
        // the IPv4 handlers for the connection whose owner object carries it, and for no other
        // connection of the same process.
        const auto owner = tcp4(l4, 1000);
        owner->tcp_proxy_port = 41000;

        expect_route(config.route<tcp, ipv4>(owner), proxy_port_action::proxy, 41000);
        expect_route(config.route<tcp, ipv4>(owner), proxy_port_action::proxy, 41000);
        EXPECT_FALSE(owner->bypass_tcp);
        for (uint16_t i = 1; i < 10; ++i)
        {
            const auto sibling = tcp4(l4, static_cast<uint16_t>(1000 + i));
            ASSERT_TRUE(sibling);
            EXPECT_FALSE(sibling->tcp_proxy_port.has_value());
            expect_route(config.route<tcp, ipv4>(sibling), proxy_port_action::none);
        }

        const auto mapped = tcp4(l4, 3000);
        ASSERT_TRUE(mapped);
        EXPECT_NE(mapped, owner) << "the supplement capture has its own owner";
        EXPECT_FALSE(mapped->tcp_proxy_port.has_value());
        expect_route(config.route<tcp, ipv4>(mapped), proxy_port_action::none);

        EXPECT_FALSE(udp4(l4, 1000)->udp_proxy_port.has_value());
        expect_route(config.route<udp, ipv4>(udp4(l4, 1000)), proxy_port_action::none);

        const auto owner6 = tcp6(l6, 1000);
        owner6->tcp_proxy_port = 41001;
        // The IPv6 handlers do not consult the optional port.
        expect_route(config.route<tcp, ipv6>(owner6), proxy_port_action::none);

        ASSERT_TRUE(l4.actualize(true, false));
        const auto refreshed = tcp4(l4, 1000);
        ASSERT_TRUE(refreshed);
        EXPECT_NE(refreshed, owner);
        EXPECT_FALSE(refreshed->tcp_proxy_port.has_value()) << "a new capture starts without the port";
        EXPECT_EQ(owner->tcp_proxy_port, std::optional<uint16_t>{ 41000 });
    }

    TEST_F(OwnerRoutingPolicyTest, PidReuseAcrossCapturesDoesNotInheritExclusion)
    {
        // PID 3500 is an excluded application in the AF_INET capture; before the AF_INET6
        // capture the PID is reused by an application that must be proxied.
        os().on_capture = [](const table_kind kind)
        {
            auto& os = fake_os::instance();
            os.images[3500] = image(kind == table_kind::tcp_v6 || kind == table_kind::udp_v6 ? L"APP.EXE" : L"BLOCKED.EXE");
        };
        for (uint16_t i = 0; i < 5; ++i)
        {
            os().tcp4.push_back(tcp4_row(3500, 0, "10.0.0.1", static_cast<uint16_t>(1000 + i), "10.9.9.9", 443));
            os().tcp6.push_back(tcp6_row(3500, 0, "::ffff:10.0.0.1", static_cast<uint16_t>(2000 + i), "::ffff:10.9.9.9", 443));
            os().udp4.push_back(udp4_row(3500, 0, "10.0.0.1", static_cast<uint16_t>(1000 + i)));
            os().udp6.push_back(udp6_row(3500, 0, "::ffff:10.0.0.1", static_cast<uint16_t>(2000 + i)));
        }
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"");
        config.excluded.push_back(L"BLOCKED");

        for (uint16_t i = 0; i < 5; ++i)
        {
            expect_route(config.route<tcp, ipv4>(tcp4(l4, static_cast<uint16_t>(1000 + i))), proxy_port_action::none);
            expect_route(config.route<udp, ipv4>(udp4(l4, static_cast<uint16_t>(1000 + i))), proxy_port_action::none);
        }
        EXPECT_TRUE(tcp4(l4, 1000)->excluded);
        EXPECT_TRUE(udp4(l4, 1000)->excluded);

        for (uint16_t i = 0; i < 5; ++i)
        {
            const auto t = tcp4(l4, static_cast<uint16_t>(2000 + i));
            const auto u = udp4(l4, static_cast<uint16_t>(2000 + i));
            ASSERT_TRUE(t && u);
            EXPECT_EQ(t->name, L"APP.EXE");
            EXPECT_EQ(u->name, L"APP.EXE");
            expect_route(config.route<tcp, ipv4>(t), proxy_port_action::proxy, 40001);
            expect_route(config.route<udp, ipv4>(u), proxy_port_action::proxy, 40002);
            EXPECT_FALSE(t->excluded) << "the new process does not inherit the old one's exclusion";
            EXPECT_FALSE(u->excluded);
        }
    }

    TEST_F(OwnerRoutingPolicyTest, UnresolvedDefaultOwnerBehaviorIsUnchanged)
    {
        os().images[3600] = image(L"APP.EXE");
        add_everywhere(3600, 1000);

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L""); // catch-all

        {
            lookup_v4 l4;
            lookup_v6 l6;
            const auto d_tcp = l4.lookup_process_for_tcp<true>(session4("10.0.0.1", 9, "10.9.9.9", 443));
            const auto d_udp = l4.lookup_process_for_udp<true>(endpoint4("10.0.0.1", 9));
            const auto d6 = l6.lookup_process_for_tcp<true>(session6("2001:db8::1", 9, "2001:db8::9", 443));
            ASSERT_TRUE(d_tcp && d_udp && d6);
            EXPECT_EQ(d_tcp->name, L"SYSTEM");
            EXPECT_EQ(d_tcp->id, 0u);
            EXPECT_FALSE(d_tcp->resolved) << "the shared default stays unresolved";
            EXPECT_EQ(d_udp, d_tcp) << "one default per lookup instance, as before";
            EXPECT_NE(d6, d_tcp);
            EXPECT_NE(d_tcp, tcp4(l4, 1000));

            // Normal mode: the catch-all matches the unresolved default.
            expect_route(config.route<tcp, ipv4>(d_tcp), proxy_port_action::proxy, 40001);
            expect_route(config.route<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 40001);
        }
        {
            lookup_v4 l4;
            config.bypass_unresolved = true; // limited mode
            const auto d = l4.lookup_process_for_tcp<true>(session4("10.0.0.1", 9, "10.9.9.9", 443));
            expect_route(config.route<tcp, ipv4>(d), proxy_port_action::none);
            EXPECT_TRUE(d->bypass_tcp);
            // Resolved owners still match in limited mode.
            expect_route(config.route<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 40001);
        }
    }

    TEST_F(OwnerRoutingPolicyTest, ServiceFallbackOwnerRemainsResolvedForRouting)
    {
        // The service lookup fails for every row: each row keeps a host-image fallback owner,
        // which is usable (resolved) even though it is never memoized.
        os().images[3700] = image(L"SVCHOST.EXE");
        for (uint16_t i = 0; i < 3; ++i)
            os().tcp4.push_back(tcp4_row(3700, 7, "10.0.0.1", static_cast<uint16_t>(1000 + i), "10.9.9.9", 443));
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"");
        config.bypass_unresolved = true;

        for (uint16_t i = 0; i < 3; ++i)
        {
            const auto owner = tcp4(l4, static_cast<uint16_t>(1000 + i));
            ASSERT_TRUE(owner);
            EXPECT_EQ(owner->name, L"SVCHOST.EXE");
            EXPECT_TRUE(owner->resolved);
            expect_route(config.route<tcp, ipv4>(owner), proxy_port_action::proxy, 40001);
        }
    }

    TEST_F(OwnerRoutingPolicyTest, ConcurrentRoutingOfConnectionsIsConsistent)
    {
        os().images[3800] = image(L"APP.EXE");
        os().images[3801] = image(L"OTHER.EXE");
        add_everywhere(3800, 1000, 50);
        add_everywhere(3801, 2000, 50);
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"APP.EXE");

        std::atomic<int> wrong{ 0 };
        std::vector<std::thread> threads;
        for (int t = 0; t < 8; ++t)
        {
            threads.emplace_back([&, t]
            {
                for (int n = 0; n < 500; ++n)
                {
                    const auto i = static_cast<uint16_t>((n + t * 7) % 50);
                    const auto a = config.route<tcp, ipv4>(tcp4(l4, static_cast<uint16_t>(1000 + i)));
                    const auto o = config.route<tcp, ipv4>(tcp4(l4, static_cast<uint16_t>(2000 + i)));
                    if (a.action != proxy_port_action::proxy || a.port != 40001 || o.action != proxy_port_action::none)
                        ++wrong;
                }
            });
        }
        for (auto& thread : threads)
            thread.join();

        EXPECT_EQ(wrong.load(), 0);
        EXPECT_FALSE(tcp4(l4, 1000)->bypass_tcp);
        EXPECT_TRUE(tcp4(l4, 2000)->bypass_tcp);
        EXPECT_FALSE(tcp4(l4, 2000)->excluded);
    }

    TEST_F(OwnerRoutingPolicyTest, OwnProcessIsNeitherProxiedNorExcluded)
    {
        // ProxiFyre's own connections are never matched: not by a catch-all rule, and not by an
        // exclusion that names its image.
        os().images[own_process_id] = image(L"BLOCKED.EXE");
        add_everywhere(own_process_id, 1000);
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"");
        config.excluded.push_back(L"BLOCKED");

        const auto t = tcp4(l4, 1000);
        const auto u = udp4(l4, 1000);
        ASSERT_TRUE(t && u);
        EXPECT_EQ(t->id, own_process_id);
        expect_route(config.route<tcp, ipv4>(t), proxy_port_action::none);
        expect_route(config.route<udp, ipv4>(u), proxy_port_action::none);
        EXPECT_FALSE(t->excluded);
        EXPECT_FALSE(u->excluded);
    }

    TEST_F(OwnerRoutingPolicyTest, PathPatternMatchesTheWholeExecutablePath)
    {
        os().images[3950] = { L"game.exe", L"C:\\Games\\Sub\\game.exe" };
        os().images[3951] = { L"game.exe", L"C:\\GamesOld\\game.exe" };
        os().images[3952] = service(L"Games");
        add_everywhere(3950, 1000);
        add_everywhere(3951, 2000);
        add_everywhere(3952, 3000);
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        // Associated as socks_local_router does: normalized ('/' becomes '\\') and upper-cased.
        ASSERT_TRUE(proxy::associate_process_name_pattern(config.proxy_to_names, 0, 1, L"c:/games/**"));
        EXPECT_EQ(config.proxy_to_names.begin()->second, L"C:\\GAMES\\**");

        expect_route(config.route<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 40001);
        // A directory pattern stops at the segment boundary, and a service owner has no path.
        expect_route(config.route<tcp, ipv4>(tcp4(l4, 2000)), proxy_port_action::none);
        expect_route(config.route<tcp, ipv4>(tcp4(l4, 3000)), proxy_port_action::none);
    }

    TEST_F(OwnerRoutingPolicyTest, ForwardSlashesInPathEntriesAreNormalized)
    {
        // Before entries were normalized, a path entry written with '/' never matched.
        os().images[3960] = { L"tool.exe", L"C:\\Tools\\tool.exe" };
        add_everywhere(3960, 1000);
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        ASSERT_TRUE(proxy::associate_process_name_pattern(config.proxy_to_names, 0, 1, L"C:/Tools/"));
        expect_route(config.route<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 40001);
    }

    TEST_F(OwnerRoutingPolicyTest, NonAsciiPathEntriesMatchInvariantUppercase)
    {
        os().images[3980] = { L"game.exe", L"C:\\Игры\\x.exe" };
        add_everywhere(3980, 1000);
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        ASSERT_TRUE(proxy::associate_process_name_pattern(config.proxy_to_names, 0, 1, L"c:/игры/**"));
        expect_route(config.route<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 40001);
    }

    TEST_F(OwnerRoutingPolicyTest, ExclusionPatternMatchesTheWholeExecutablePath)
    {
        os().images[3970] = { L"game.exe", L"C:\\Games\\game.exe" };
        os().images[3971] = { L"game.exe", L"D:\\Copy\\C:\\Games\\game.exe" };
        add_everywhere(3970, 1000);
        add_everywhere(3971, 2000);
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"");
        // Stored as socks_local_router::exclude_process_name stores it.
        config.excluded.push_back(iphelper::network_process::to_upper(proxy::normalize_app_match_entry(L"c:/games/*.exe")));

        const auto excluded = tcp4(l4, 1000);
        expect_route(config.route<tcp, ipv4>(excluded), proxy_port_action::none);
        EXPECT_TRUE(excluded->excluded);

        const auto other = tcp4(l4, 2000);
        expect_route(config.route<tcp, ipv4>(other), proxy_port_action::proxy, 40001);
        EXPECT_FALSE(other->excluded) << "a pattern exclusion is anchored, unlike a substring exclusion";
    }

    TEST_F(OwnerRoutingPolicyTest, RefreshedCaptureStartsWithFreshRoutingState)
    {
        os().images[3900] = image(L"OTHER.EXE");
        add_everywhere(3900, 1000);
        lookup_v4 l4;

        routing_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"APP.EXE");

        const auto before = tcp4(l4, 1000);
        expect_route(config.route<tcp, ipv4>(before), proxy_port_action::none);
        ASSERT_TRUE(before->bypass_tcp);

        ASSERT_TRUE(l4.actualize(true, true));
        const auto after = tcp4(l4, 1000);
        ASSERT_TRUE(after);
        EXPECT_NE(after, before);
        expect_untouched(after);
        EXPECT_TRUE(before->bypass_tcp) << "an owner already handed out keeps its state";
    }

    // ------------------------------------------------------------------------------------
    // Runtime configuration changes
    // ------------------------------------------------------------------------------------

    /// Owners of every ingestion loop, routed by the packet handler of the loop's transport and
    /// address family, while the configuration changes between two connections of one process.
    class OwnerRoutingConfigurationChangeTest : public loop_fixture
    {
    protected:
        /// The handler's owner decision for one packet of @p owner in this loop's transport and family.
        proxy_port_result route(const routing_config& config, const process_ptr& owner)
        {
            switch (h().which())
            {
            case loop::tcp_v4:
            case loop::tcp_v4_mapped: return config.route<tcp, ipv4>(owner);
            case loop::udp_v4:
            case loop::udp_v4_mapped: return config.route<udp, ipv4>(owner);
            case loop::tcp_v6: return config.route<tcp, ipv6>(owner);
            case loop::udp_v6: return config.route<udp, ipv6>(owner);
            }
            return {};
        }

        /// The listener @p offer provides to this loop's transport and family.
        uint16_t listener_port(const proxy_offer& offer) const
        {
            switch (h().which())
            {
            case loop::tcp_v4:
            case loop::tcp_v4_mapped: return offer.tcp4_port;
            case loop::udp_v4:
            case loop::udp_v4_mapped: return offer.udp4_port;
            case loop::tcp_v6: return offer.tcp6_port;
            case loop::udp_v6: return offer.udp6_port;
            }
            return 0;
        }

        bool bypassed(const process_ptr& owner) const
        {
            return h().tcp() ? owner->bypass_tcp.load() : owner->bypass_udp.load();
        }
    };

    TEST_P(OwnerRoutingConfigurationChangeTest, AssociationAddedAfterOneRowWasRoutedAppliesToTheUntouchedRow)
    {
        // Two connections of one process are captured by the production ingestion (one
        // enrichment for the identity).
        os().images[3000] = image(L"APP.EXE");
        h().add_row(3000, 0, 0);
        h().add_row(3000, 0, 1);
        const auto m = mark();
        ASSERT_TRUE(h().refresh());
        EXPECT_EQ(os().capture_since(m, h().capture()).owner_lookups, 1) << "the identity is enriched once";

        routing_config config;
        config.proxies.push_back({}); // a proxy is configured, but no application is associated yet

        // The first connection's first packet: nothing matches, it passes, and its owner caches
        // the transport bypass.
        const auto first = h().owner(0);
        const auto second = h().owner(1);
        ASSERT_TRUE(first && second);
        expect_route(route(config, first), proxy_port_action::none);
        EXPECT_TRUE(bypassed(first));
        expect_untouched(second);

        // The runtime configuration change socks_local_router::associate_process_name_to_proxy makes.
        ASSERT_TRUE(proxy::associate_process_name_pattern(config.proxy_to_names, 0, config.proxies.size(), L"app.exe"));

        // The second connection's first packet, without any refresh of the ownership tables:
        // it selects the new association, as an independently enriched owner did before the
        // memo. A bypass cached while routing the first connection must not reach it.
        expect_route(route(config, second), proxy_port_action::proxy, listener_port(config.proxies[0]));
        EXPECT_FALSE(bypassed(second));
        EXPECT_FALSE(second->excluded);

        // The connection already routed keeps the decision cached on its own owner until the
        // next capture publishes a new owner for it (the behavior before the memo).
        expect_route(route(config, first), proxy_port_action::none);
        EXPECT_TRUE(bypassed(first));

        ASSERT_TRUE(h().refresh());
        expect_route(route(config, h().owner(0)), proxy_port_action::proxy, listener_port(config.proxies[0]));
        expect_route(route(config, h().owner(1)), proxy_port_action::proxy, listener_port(config.proxies[0]));
    }

    TEST_P(OwnerRoutingConfigurationChangeTest, LaterAssociationDoesNotOvertakeTheFirstMatch)
    {
        // The catch-all is associated first; a later, more specific association for the same
        // process is appended after it and does not change which proxy the process selects.
        os().images[3010] = image(L"APP.EXE");
        h().add_row(3010, 0, 0);
        h().add_row(3010, 0, 1);
        ASSERT_TRUE(h().refresh());

        routing_config config;
        config.proxies.push_back({});
        proxy_offer second_proxy;
        second_proxy.tcp4_port = 42001;
        second_proxy.udp4_port = 42002;
        second_proxy.tcp6_port = 42003;
        second_proxy.udp6_port = 42004;
        config.proxies.push_back(second_proxy);
        ASSERT_TRUE(proxy::associate_process_name_pattern(config.proxy_to_names, 0, config.proxies.size(), L""));

        expect_route(route(config, h().owner(0)), proxy_port_action::proxy, listener_port(config.proxies[0]));

        ASSERT_TRUE(proxy::associate_process_name_pattern(config.proxy_to_names, 1, config.proxies.size(), L"APP.EXE"));
        expect_route(route(config, h().owner(1)), proxy_port_action::proxy, listener_port(config.proxies[0]));
        expect_route(route(config, h().owner(0)), proxy_port_action::proxy, listener_port(config.proxies[0]));
    }

    TEST_P(OwnerRoutingConfigurationChangeTest, ExclusionAddedAfterOneRowWasRoutedAppliesToBothRows)
    {
        // A proxy decision is not cached, so an exclusion added at runtime is honored by the
        // next packet of either connection.
        os().images[3020] = image(L"BLOCKED.EXE");
        h().add_row(3020, 0, 0);
        h().add_row(3020, 0, 1);
        ASSERT_TRUE(h().refresh());

        routing_config config;
        config.proxies.push_back({});
        ASSERT_TRUE(proxy::associate_process_name_pattern(config.proxy_to_names, 0, config.proxies.size(), L""));

        const auto first = h().owner(0);
        const auto second = h().owner(1);
        ASSERT_TRUE(first && second);
        expect_route(route(config, first), proxy_port_action::proxy, listener_port(config.proxies[0]));
        EXPECT_FALSE(first->excluded);

        config.excluded.push_back(L"BLOCKED"); // exclude_process_name's upper-cased entry

        expect_route(route(config, second), proxy_port_action::none);
        EXPECT_TRUE(second->excluded);
        expect_route(route(config, first), proxy_port_action::none);
        EXPECT_TRUE(first->excluded);
    }

    INSTANTIATE_TEST_CASE_P(AllIngestionLoops, OwnerRoutingConfigurationChangeTest,
        ::testing::ValuesIn(all_loops), loop_name);

    TEST(OwnerRoutingAssociationTest, OutOfRangeProxyIndexIsRejectedAndChangesNothing)
    {
        std::multimap<size_t, std::wstring> proxy_to_names;
        EXPECT_FALSE(proxy::associate_process_name_pattern(proxy_to_names, 1, 1, L"app.exe"));
        EXPECT_FALSE(proxy::associate_process_name_pattern(proxy_to_names, 0, 0, L"app.exe"));
        EXPECT_TRUE(proxy_to_names.empty());

        ASSERT_TRUE(proxy::associate_process_name_pattern(proxy_to_names, 0, 1, L"app.exe"));
        ASSERT_EQ(proxy_to_names.size(), 1u);
        EXPECT_EQ(proxy_to_names.begin()->first, 0u);
        EXPECT_EQ(proxy_to_names.begin()->second, L"APP.EXE") << "the pattern is upper-cased, as the router matches it";

        ASSERT_TRUE(proxy::associate_process_name_pattern(proxy_to_names, 0, 1, L"c:/apps/**"));
        EXPECT_EQ(std::next(proxy_to_names.begin())->second, L"C:\\APPS\\**")
            << "'/' is normalized to '\\' for every entry";
    }

    // ------------------------------------------------------------------------------------
    // Child-process inheritance (select_proxy_port() with ancestors). The ancestry comes from a
    // scripted callback here; on Windows it is the ETW-backed process tree.

    struct inheritance_config : routing_config
    {
        std::vector<bool> include_children;
        std::vector<proxy::inheritance_ancestor> ancestry;
        mutable int ancestry_queries{ 0 };
        mutable std::vector<std::wstring> inherited_from;
        mutable std::vector<std::wstring> chain_broken_at;

        [[nodiscard]] proxy::owner_match_rules inheriting_rules(const bool active) const
        {
            auto r = rules();
            r.include_children = active ? &include_children : nullptr;
            return r;
        }

        template <owner_transport Transport, owner_family Family>
        [[nodiscard]] proxy_port_result route_inheriting(const process_ptr& owner, const bool active = true) const
        {
            EXPECT_TRUE(owner);
            if (!owner)
                return {};
            return proxy::route_owner<Transport, Family>(*owner, [&]
            {
                return proxy::select_proxy_port(inheriting_rules(active), *owner,
                    [this](const size_t id) { return target<Transport, Family>(id); },
                    [this](const iphelper::network_process&, std::vector<proxy::inheritance_ancestor>& out)
                    {
                        ++ancestry_queries;
                        out = ancestry;
                    },
                    [this](const proxy::rule_match&, const proxy::inheritance_ancestor& a)
                    {
                        inherited_from.push_back(a.name);
                    },
                    [this](const proxy::rule_match&, const proxy::inheritance_ancestor& a)
                    {
                        chain_broken_at.push_back(a.name);
                    });
            });
        }
    };

    TEST_F(OwnerRoutingPolicyTest, InheritanceInactiveIsTheFirstMatchLoop)
    {
        os().images[4000] = image(L"CHILD.EXE");
        os().images[4001] = image(L"CODEX.EXE");
        add_everywhere(4000, 1000);
        add_everywhere(4001, 2000);
        lookup_v4 l4;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.include_children = { true };
        config.ancestry = { { 4001, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 1000), false), proxy_port_action::none);
        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 2000), false), proxy_port_action::proxy, 40001);
        EXPECT_EQ(config.ancestry_queries, 0) << "no ancestry without active inheritance";
    }

    TEST_F(OwnerRoutingPolicyTest, ChildInheritsTheProxyOfItsAncestorsRule)
    {
        os().images[4100] = image(L"NODE.EXE");
        add_everywhere(4100, 1000);
        lookup_v4 l4;
        lookup_v6 l6;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxies.push_back({ .tcp4_port = 41001, .udp4_port = 41002, .tcp6_port = 41003, .udp6_port = 41004 });
        config.proxy_to_names.emplace(0, L"BROWSER.EXE");
        config.proxy_to_names.emplace(1, L"CODEX.EXE");
        config.include_children = { false, true };
        config.ancestry = { { 4099, L"CMD.EXE", L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE" },
            { 4098, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 41001);
        expect_route(config.route_inheriting<udp, ipv4>(udp4(l4, 1000)), proxy_port_action::proxy, 41002);
        expect_route(config.route_inheriting<tcp, ipv6>(tcp6(l6, 1000)), proxy_port_action::proxy, 41003);
        EXPECT_EQ(config.inherited_from, (std::vector<std::wstring>{ L"CODEX.EXE", L"CODEX.EXE", L"CODEX.EXE" }));

        // The decision is cached per connection like a direct one.
        const auto owner = tcp4(l4, 1001);
        expect_route(config.route_inheriting<tcp, ipv4>(owner), proxy_port_action::proxy, 41001);
        const int queries = config.ancestry_queries;
        expect_route(config.route_inheriting<tcp, ipv4>(owner), proxy_port_action::proxy, 41001);
        EXPECT_EQ(config.ancestry_queries, queries) << "the selected rule is cached on the connection";
    }

    TEST_F(OwnerRoutingPolicyTest, AnInheritedDecisionIsMadeOncePerConnectionAndDoesNotFlip)
    {
        os().images[4150] = image(L"NODE.EXE");
        add_everywhere(4150, 1000);
        lookup_v4 l4;
        lookup_v6 l6;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxies.push_back({ .tcp4_port = 41001, .udp4_port = 41002, .tcp6_port = 41003 });
        config.proxy_to_names.emplace(0, L"BROWSER.EXE");
        config.proxy_to_names.emplace(1, L"CODEX.EXE");
        config.include_children = { false, true };
        config.ancestry = { { 4149, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        const auto owner = tcp4(l4, 1000);
        for (int packet = 0; packet < 5; ++packet)
            expect_route(config.route_inheriting<tcp, ipv4>(owner), proxy_port_action::proxy, 41001);
        EXPECT_EQ(config.ancestry_queries, 1) << "one walk for the connection, none per packet";
        EXPECT_EQ(config.inherited_from.size(), 1u);
        EXPECT_EQ(owner->selected_rule.load(), iphelper::network_process::rule_proxy_base + 1);

        // The ancestry changes (the tree learned something new): the connection keeps its proxy.
        config.ancestry.clear();
        expect_route(config.route_inheriting<tcp, ipv4>(owner), proxy_port_action::proxy, 41001);
        EXPECT_EQ(config.ancestry_queries, 1);

        // A connection that was decided as unmatched stays unmatched in the same way.
        const auto direct = tcp6(l6, 1000);
        expect_route(config.route_inheriting<tcp, ipv6>(direct), proxy_port_action::none);
        EXPECT_EQ(direct->selected_rule.load(), iphelper::network_process::rule_none);
        config.ancestry = { { 4149, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };
        direct->bypass_tcp = false; // even past the bypass flag, the cached rule decides
        expect_route(config.route_inheriting<tcp, ipv6>(direct), proxy_port_action::none);
        EXPECT_EQ(config.ancestry_queries, 2);

        // Without active inheritance the cache is neither read nor written (the 2.9.0 path).
        const auto plain = tcp4(l4, 1001);
        expect_route(config.route_inheriting<tcp, ipv4>(plain, false), proxy_port_action::none);
        EXPECT_EQ(plain->selected_rule.load(), iphelper::network_process::rule_unset);
    }

    TEST_F(OwnerRoutingPolicyTest, AnInheritedDecisionSurvivesTheNextTableCapture)
    {
        os().images[4160] = image(L"NODE.EXE");
        os().images[4161] = image(L"OTHER.EXE");
        add_everywhere(4160, 1000);
        lookup_v4 l4;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxies.push_back({ .tcp4_port = 41001 });
        config.proxy_to_names.emplace(0, L"BROWSER.EXE");
        config.proxy_to_names.emplace(1, L"CODEX.EXE");
        config.include_children = { false, true };
        config.ancestry = { { 4159, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        const auto before = tcp4(l4, 1000);
        expect_route(config.route_inheriting<tcp, ipv4>(before), proxy_port_action::proxy, 41001);
        ASSERT_EQ(config.ancestry_queries, 1);

        // Every capture publishes a new owner object for the row. The connection stays decided,
        // although the process tree no longer reports the ancestor.
        config.ancestry.clear();
        ASSERT_TRUE(l4.actualize(true, true));
        const auto after = tcp4(l4, 1000);
        ASSERT_TRUE(after);
        EXPECT_NE(after.get(), before.get()) << "the capture published a new owner object";
        EXPECT_NE(after->selected_rule.load(), iphelper::network_process::rule_unset);
        expect_route(config.route_inheriting<tcp, ipv4>(after), proxy_port_action::proxy, 41001);
        EXPECT_EQ(config.ancestry_queries, 1) << "the decision was carried over, not made again";

        // A row whose owner changed between captures (the PID was reused for the same key) is
        // decided afresh.
        for (auto& row : os().tcp4)
            row.dwOwningPid = 4161;
        ASSERT_TRUE(l4.actualize(true, true));
        const auto reused = tcp4(l4, 1000);
        ASSERT_TRUE(reused);
        EXPECT_EQ(reused->id, 4161u);
        EXPECT_EQ(reused->selected_rule.load(), iphelper::network_process::rule_unset);
        expect_route(config.route_inheriting<tcp, ipv4>(reused), proxy_port_action::none);
        EXPECT_EQ(config.ancestry_queries, 2);
    }

    TEST_F(OwnerRoutingPolicyTest, AnAncestorWithoutIncludeChildrenIsNotInherited)
    {
        os().images[4200] = image(L"NODE.EXE");
        add_everywhere(4200, 1000);
        lookup_v4 l4;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxies.push_back({ .tcp4_port = 41001 });
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.proxy_to_names.emplace(1, L"PARENT.EXE");
        config.include_children = { true, false };
        config.ancestry = { { 4199, L"PARENT.EXE", L"C:\\PARENT.EXE" } };

        const auto owner = tcp4(l4, 1000);
        expect_route(config.route_inheriting<tcp, ipv4>(owner), proxy_port_action::none);
        EXPECT_TRUE(owner->bypass_tcp) << "an unmatched owner bypasses as in 2.9.0";
        EXPECT_TRUE(config.inherited_from.empty());
    }

    TEST_F(OwnerRoutingPolicyTest, ExcludedOrOwnOwnersNeverInherit)
    {
        os().images[4300] = image(L"NODE.EXE");
        os().images[own_process_id] = image(L"PROXIFYRE.EXE");
        add_everywhere(4300, 1000);
        add_everywhere(own_process_id, 2000);
        lookup_v4 l4;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.excluded.push_back(L"NODE");
        config.include_children = { true };
        config.ancestry = { { 4299, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        const auto excluded = tcp4(l4, 1000);
        expect_route(config.route_inheriting<tcp, ipv4>(excluded), proxy_port_action::none);
        EXPECT_TRUE(excluded->excluded) << "the exclusion is applied before inheritance";

        const auto own = tcp4(l4, 2000);
        expect_route(config.route_inheriting<tcp, ipv4>(own), proxy_port_action::none);
        EXPECT_FALSE(own->excluded);
        EXPECT_EQ(config.ancestry_queries, 0) << "ineligible owners never query their ancestry";
    }

    TEST_F(OwnerRoutingPolicyTest, UnresolvedOwnersInLimitedModeNeverInherit)
    {
        inheritance_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.include_children = { true };
        config.bypass_unresolved = true;
        config.ancestry = { { 4399, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        lookup_v4 l4;
        const auto d = l4.lookup_process_for_tcp<true>(session4("10.0.0.1", 9, "10.9.9.9", 443));
        ASSERT_TRUE(d);
        EXPECT_FALSE(d->resolved);
        expect_route(config.route_inheriting<tcp, ipv4>(d), proxy_port_action::none);
        EXPECT_TRUE(d->bypass_tcp);
        EXPECT_EQ(config.ancestry_queries, 0);
    }

    TEST_F(OwnerRoutingPolicyTest, DirectMatchAndCatchAllAroundInheritance)
    {
        os().images[4400] = image(L"BROWSER.EXE");
        os().images[4401] = image(L"NOTEPAD.EXE");
        add_everywhere(4400, 1000);
        add_everywhere(4401, 2000);
        lookup_v4 l4;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxies.push_back({ .tcp4_port = 41001 });
        config.proxies.push_back({ .tcp4_port = 42001 });
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.proxy_to_names.emplace(1, L"BROWSER.EXE");
        config.proxy_to_names.emplace(2, L"");
        config.include_children = { true, false, false };
        config.ancestry = { { 4399, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        // A direct match beats an inheriting ancestor.
        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 41001);
        // Inheritance beats the catch-all.
        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 2000)), proxy_port_action::proxy, 40001);
        // No inheriting ancestor: the catch-all.
        config.ancestry.clear();
        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 2001)), proxy_port_action::proxy, 42001);
    }

    TEST_F(OwnerRoutingPolicyTest, InheritedProxyWithoutTheTransportDecidesAsDirectAndWithoutTheFamilyBlocks)
    {
        os().images[4500] = image(L"NODE.EXE");
        add_everywhere(4500, 1000);
        lookup_v4 l4;
        lookup_v6 l6;

        inheritance_config config;
        config.proxies.push_back({ .udp = false, .ipv6 = false });
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.include_children = { true };
        config.ancestry = { { 4499, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        expect_route(config.route_inheriting<udp, ipv4>(udp4(l4, 1000)), proxy_port_action::none);
        expect_route(config.route_inheriting<tcp, ipv6>(tcp6(l6, 1000)), proxy_port_action::block);
        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 40001);
    }

    TEST_F(OwnerRoutingPolicyTest, AnExcludedAncestorBreaksTheChainButNotTheOwner)
    {
        os().images[4600] = image(L"NODE.EXE");
        add_everywhere(4600, 1000);
        lookup_v4 l4;
        lookup_v6 l6;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.excluded.push_back(L"PWSH");
        config.include_children = { true };
        config.ancestry = { { 4599, L"CMD.EXE", L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE" },
            { 4598, L"PWSH.EXE", L"C:\\PROGRAM FILES\\POWERSHELL\\7\\PWSH.EXE" },
            { 4597, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        // No catch-all: the owner is not proxied, and it is not marked excluded itself.
        const auto owner = tcp4(l4, 1000);
        expect_route(config.route_inheriting<tcp, ipv4>(owner), proxy_port_action::none);
        EXPECT_FALSE(owner->excluded) << "only the ancestor is excluded";
        EXPECT_TRUE(owner->bypass_tcp);
        EXPECT_EQ(config.chain_broken_at, (std::vector<std::wstring>{ L"PWSH.EXE" }));
        EXPECT_TRUE(config.inherited_from.empty());
        expect_route(config.route_inheriting<tcp, ipv6>(tcp6(l6, 1000)), proxy_port_action::none);

        // Without the exclusion the same chain inherits.
        config.excluded.clear();
        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 1001)), proxy_port_action::proxy, 40001);
    }

    TEST_F(OwnerRoutingPolicyTest, AnExcludedAncestorFallsThroughToTheCatchAll)
    {
        os().images[4700] = image(L"NODE.EXE");
        add_everywhere(4700, 1000);
        lookup_v4 l4;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxies.push_back({ .tcp4_port = 42001 });
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.proxy_to_names.emplace(1, L"");
        config.excluded.push_back(L"PWSH");
        config.include_children = { true, false };
        config.ancestry = { { 4698, L"PWSH.EXE", L"C:\\PWSH.EXE" }, { 4697, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        expect_route(config.route_inheriting<tcp, ipv4>(tcp4(l4, 1000)), proxy_port_action::proxy, 42001);
        EXPECT_EQ(config.chain_broken_at, (std::vector<std::wstring>{ L"PWSH.EXE" }));
    }

    TEST_F(OwnerRoutingPolicyTest, TheOwnersOwnExclusionStillWinsBeforeAnyChain)
    {
        // Parity: a process excluded as an owner and the same process excluded as an ancestor
        // use the same exclusion test.
        os().images[4800] = image(L"PWSH.EXE");
        add_everywhere(4800, 1000);
        lookup_v4 l4;

        inheritance_config config;
        config.proxies.push_back({});
        config.proxy_to_names.emplace(0, L"CODEX.EXE");
        config.excluded = { L"C:\\PROGRAM FILES\\POWERSHELL\\", L"PWSH" };
        config.include_children = { true };
        config.ancestry = { { 4797, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE" } };

        const auto owner = tcp4(l4, 1000);
        expect_route(config.route_inheriting<tcp, ipv4>(owner), proxy_port_action::none);
        EXPECT_TRUE(owner->excluded);
        EXPECT_EQ(config.ancestry_queries, 0) << "an excluded owner never walks its chain";
        EXPECT_TRUE(config.chain_broken_at.empty());
    }
}
