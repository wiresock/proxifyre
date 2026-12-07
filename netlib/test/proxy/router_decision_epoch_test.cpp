// The router's configuration epoch (socks_local_router::decision_epoch_).
//
// Every setter of the rules, the exclusions, or the includeChildren flags, and each start of
// process-tree tracking, must bump the epoch so a connection decided under an older
// configuration is decided again. This file is Windows-only: socks_local_router.h does not
// build outside the Windows test project (it is not in run-portable-tests.sh).

#include "pch.h"
#include "../../src/proxy/socks_local_router.h"

namespace proxy
{
    struct socks_local_router_test_access
    {
        static std::uint32_t epoch(const socks_local_router& router) noexcept
        {
            return router.decision_epoch_;
        }

        static void start_tracking(socks_local_router& router)
        {
            router.start_process_tree_tracking();
        }
    };
}

namespace
{
    TEST(RouterDecisionEpoch, EachSetterAndATrackingStartBumpTheEpoch)
    {
        using proxy::socks_local_router;
        using access = proxy::socks_local_router_test_access;

        socks_local_router router;
        const auto initial = access::epoch(router);
        EXPECT_EQ(initial, 0u);

        const auto id = router.add_socks5_proxy("127.0.0.1:1", socks_local_router::supported_protocols::tcp,
            std::nullopt, socks_local_router::supported_address_families::ipv4, {}, false);
        ASSERT_TRUE(id.has_value()) << "adding a proxy must succeed so the setters have a valid index";
        EXPECT_EQ(access::epoch(router), initial) << "adding a proxy does not change the matching rules";

        ASSERT_TRUE(router.associate_process_name_to_proxy(L"app.exe", *id));
        const auto after_associate = access::epoch(router);
        EXPECT_NE(after_associate, initial);

        ASSERT_TRUE(router.set_proxy_include_children(*id, true));
        const auto after_include = access::epoch(router);
        EXPECT_NE(after_include, after_associate);

        ASSERT_TRUE(router.exclude_process_name(L"other.exe"));
        const auto after_exclude = access::epoch(router);
        EXPECT_NE(after_exclude, after_include);

        // start_process_tree_tracking bumps before it decides whether the session is needed.
        access::start_tracking(router);
        const auto after_start = access::epoch(router);
        EXPECT_NE(after_start, after_exclude);

        EXPECT_FALSE(router.set_proxy_include_children(*id + 10, true));
        EXPECT_FALSE(router.associate_process_name_to_proxy(L"app.exe", *id + 10));
        EXPECT_EQ(access::epoch(router), after_start) << "a rejected setter must not bump the epoch";
    }
}
