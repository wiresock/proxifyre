// The per-connection routing decision of child-process inheritance: how select_proxy_port()
// (process_routing_policy.h) stores it on the owner object, and how process_lookup carries it to the
// object of the next table capture (owner_row_carry.h).
//
// Both headers are free of Windows types, so this test builds against a stub of
// iphelper::network_process and runs outside the Windows test project (see
// netlib/test/portable/run-portable-tests.sh). It must not be added to the Windows netlib-tests
// project, which has the real network_process (owner_routing_policy_test.cpp covers that side).

#include "pch.h"

#include <atomic>
#include <cstdint>
#include <cwctype>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <new>
#include <unordered_map>
#include <vector>

namespace iphelper
{
    /// The members of network_process that the routing policy and the row carry use.
    struct network_process
    {
        unsigned long id{};
        std::int64_t created{};
        std::wstring name;
        std::wstring path_name;
        bool resolved{ true };
        std::atomic<bool> excluded{ false };
        std::atomic<bool> bypass_tcp{ false };
        std::atomic<bool> bypass_udp{ false };
        std::optional<std::uint16_t> tcp_proxy_port;
        std::optional<std::uint16_t> udp_proxy_port;
        std::atomic<std::uint64_t> selected_rule{ rule_unset };
        static constexpr std::uint64_t rule_unset = 0;
        static constexpr std::uint64_t rule_none = 1;
        static constexpr std::uint64_t rule_proxy_base = 2;

        static std::wstring to_upper(std::wstring s)
        {
            for (auto& c : s)
                c = static_cast<wchar_t>(std::towupper(c));
            return s;
        }
    };
}

#include "../../src/iphelper/owner_row_carry.h"
#include "../../src/proxy/process_routing_policy.h"

namespace
{
    using iphelper::network_process;
    using namespace proxy;

    proxy_route_target target(const std::size_t id)
    {
        return { true, true, static_cast<std::uint16_t>(1000 + id) };
    }

    const auto ignore = [](const rule_match&, const inheritance_ancestor&) {};

    struct fixture
    {
        std::multimap<std::size_t, std::wstring> names{ { 0, L"CODEX" }, { 1, L"" } };
        std::vector<std::wstring> excludes;
        std::vector<bool> include_children{ true, false };
        std::uint32_t epoch{ 0 };
        int walks{ 0 };
        bool parent_known{ true };

        owner_match_rules rules() const
        {
            return { names, excludes, false, 9999, &include_children, epoch };
        }

        proxy_port_result route(network_process& owner)
        {
            return select_proxy_port(rules(), owner, target,
                [this](const network_process&, std::vector<inheritance_ancestor>& out)
                {
                    ++walks;
                    if (parent_known)
                        out.push_back({ 1, L"CODEX.EXE", L"C:\\C\\CODEX.EXE" });
                },
                ignore, ignore);
        }
    };

    std::shared_ptr<network_process> make_owner(const unsigned long id, const std::int64_t created = 0)
    {
        auto owner = std::make_shared<network_process>();
        owner->id = id;
        owner->created = created;
        owner->name = L"NODE.EXE";
        owner->path_name = L"C:\\N\\NODE.EXE";
        return owner;
    }

    using table_t = std::unordered_map<int, std::shared_ptr<network_process>>;
}

TEST(OwnerRowCache, AnInheritedDecisionIsMadeOnceAndDoesNotFlip)
{
    fixture f;
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";

    const auto first = f.route(owner);
    f.parent_known = false; // the process tree changes: the connection must not move
    const auto second = f.route(owner);
    const auto third = f.route(owner);

    EXPECT_EQ(first.port, 1000);
    EXPECT_EQ(second.port, 1000);
    EXPECT_EQ(third.port, 1000);
    EXPECT_EQ(f.walks, 1) << "the ancestry is walked once for the connection, never per packet";
    EXPECT_EQ(owner.selected_rule.load(), network_process::rule_proxy_base + 0u);
}

TEST(OwnerRowCache, TheCachedRuleIsTheSelectedOneAndServesEveryTransport)
{
    // Rule 0 is the inherited one in the first case, rule 1 (the catch-all) in the second.
    fixture f;
    network_process inheriting;
    inheriting.id = 5;
    inheriting.name = L"NODE.EXE";
    inheriting.path_name = L"C:\\N\\NODE.EXE";
    (void)f.route(inheriting);
    EXPECT_EQ(inheriting.selected_rule.load() & selected_rule_code_mask, network_process::rule_proxy_base + 0u);

    fixture g;
    g.parent_known = false;
    network_process catch_all;
    catch_all.id = 6;
    catch_all.name = L"NODE.EXE";
    catch_all.path_name = L"C:\\N\\NODE.EXE";
    EXPECT_EQ(g.route(catch_all).port, 1001);
    EXPECT_EQ(catch_all.selected_rule.load() & selected_rule_code_mask, network_process::rule_proxy_base + 1u);
    g.parent_known = true;
    EXPECT_EQ(g.route(catch_all).port, 1001) << "the connection keeps the catch-all it was decided on";
    EXPECT_EQ(g.walks, 1);

    // The target is resolved per call from the cached rule, so a proxy without the transport
    // decides as direct without a new selection.
    network_process other;
    other.id = 7;
    other.name = L"NODE.EXE";
    other.path_name = L"C:\\N\\NODE.EXE";
    int walks = 0;
    const auto without_transport = [](const std::size_t) { return proxy_route_target{ false, true, std::uint16_t{ 1 } }; };
    const auto walk = [&](const network_process&, std::vector<inheritance_ancestor>& out)
    {
        ++walks;
        out.push_back({ 1, L"CODEX.EXE", L"C:\\C\\CODEX.EXE" });
    };
    fixture h;
    EXPECT_EQ(static_cast<int>(select_proxy_port(h.rules(), other, without_transport, walk, ignore, ignore).action),
        static_cast<int>(proxy_port_action::none));
    EXPECT_EQ(static_cast<int>(select_proxy_port(h.rules(), other, target, walk, ignore, ignore).port), 1000);
    EXPECT_EQ(walks, 1);
}

TEST(OwnerRowCache, ARuntimeConfigurationChangeInvalidatesTheCachedRule)
{
    fixture f;
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";
    EXPECT_EQ(f.route(owner).port, 1000);
    EXPECT_EQ(f.walks, 1);

    f.epoch = 1; // an exclusion was added, say
    f.excludes.push_back(L"NODE");
    EXPECT_EQ(static_cast<int>(f.route(owner).action), static_cast<int>(proxy_port_action::none));
    EXPECT_TRUE(owner.excluded) << "decided again under the new epoch";
    EXPECT_EQ(owner.selected_rule.load(), (1ull << selected_rule_epoch_shift) | network_process::rule_none);
}

TEST(OwnerRowCache, AnExcludedOwnerIsCachedAsNone)
{
    fixture f;
    f.excludes.push_back(L"NODE");
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\NODE.EXE";
    EXPECT_EQ(static_cast<int>(f.route(owner).action), static_cast<int>(proxy_port_action::none));
    EXPECT_EQ(owner.selected_rule.load(), network_process::rule_none);
    EXPECT_EQ(f.walks, 0);
}

TEST(OwnerRowCache, WithoutInheritanceTheCacheIsNeitherReadNorWritten)
{
    // The 2.9.0 first-match loop: same results as the plain overload, no ancestry, no cache.
    iphelper::reset_row_decision_carry();
    std::mt19937 rng(4242);
    const std::vector<std::wstring> pool = { L"", L"CODEX", L"NODE", L"\\TOOLS\\", L"C:\\APPS\\**", L"GIT" };
    const std::vector<std::wstring> names = { L"CODEX.EXE", L"NODE.EXE", L"GIT.EXE", L"X.EXE" };
    for (int i = 0; i < 5000; ++i)
    {
        std::multimap<std::size_t, std::wstring> by_proxy;
        const std::size_t proxies = 1 + rng() % 3;
        for (std::size_t r = 0; r < proxies; ++r)
            for (std::size_t k = rng() % 3; k > 0; --k)
                by_proxy.emplace(r, pool[rng() % pool.size()]);
        std::vector<std::wstring> excludes;
        if (rng() % 3 == 0)
            excludes.push_back(L"GIT");
        const owner_match_rules rules{ by_proxy, excludes, false, 9999, nullptr };

        network_process a;
        network_process b;
        a.id = b.id = 5;
        a.name = b.name = names[rng() % names.size()];
        a.path_name = b.path_name = (rng() % 2 ? L"C:\\APPS\\" : L"D:\\TOOLS\\") + a.name;
        int walks = 0;
        const auto walk = [&](const network_process&, std::vector<inheritance_ancestor>&) { ++walks; };
        const auto with_walk = select_proxy_port(rules, a, target, walk, ignore, ignore);
        const auto plain = select_proxy_port(rules, b, target);
        ASSERT_EQ(static_cast<int>(with_walk.action), static_cast<int>(plain.action));
        ASSERT_EQ(with_walk.port, plain.port);
        ASSERT_EQ(walks, 0);
        ASSERT_EQ(a.selected_rule.load(), 0u);
        ASSERT_EQ(a.excluded.load(), b.excluded.load());
    }
    EXPECT_FALSE(iphelper::any_row_decision_stored()) << "the OFF path must not arm the table carry";
}

TEST(OwnerRowCarry, TheDecisionFollowsTheSameConnectionIntoTheNextCapture)
{
    fixture f;
    table_t previous;
    previous[1] = make_owner(5, 100);
    previous[2] = make_owner(6, 200);
    previous[3] = make_owner(7, 300);
    previous[4] = make_owner(8, 400); // never decided
    for (int key : { 1, 2, 3 })
        EXPECT_EQ(f.route(*previous[key]).port, 1000);
    EXPECT_EQ(f.walks, 3);

    table_t fresh;
    fresh[1] = make_owner(5, 100);   // the same connection
    fresh[2] = make_owner(99, 200);  // the PID changed
    fresh[3] = make_owner(7, 301);   // the creation timestamp changed: a different connection
    fresh[4] = make_owner(8, 400);   // nothing was decided before
    fresh[5] = make_owner(9, 500);   // a new row

    EXPECT_EQ(iphelper::carry_row_decisions(fresh, previous), 1u);

    f.parent_known = false; // the tree no longer knows the parent
    EXPECT_EQ(f.route(*fresh[1]).port, 1000) << "carried: no flip and no walk";
    EXPECT_EQ(f.walks, 3);
    EXPECT_EQ(f.route(*fresh[2]).port, 1001) << "another process: decided afresh";
    EXPECT_EQ(f.route(*fresh[3]).port, 1001);
    EXPECT_EQ(f.route(*fresh[4]).port, 1001);
    EXPECT_EQ(f.route(*fresh[5]).port, 1001);
    EXPECT_EQ(f.walks, 7);
}

TEST(OwnerRowCarry, ARowThatLeftTheTableIsNotCarriedToAnotherKey)
{
    fixture f;
    table_t previous;
    previous[1] = make_owner(5, 100);
    (void)f.route(*previous[1]);

    table_t fresh;
    fresh[2] = make_owner(5, 100); // same process, another connection key
    EXPECT_EQ(iphelper::carry_row_decisions(fresh, previous), 0u);
    EXPECT_EQ(fresh[2]->selected_rule.load(), 0u);

    table_t empty;
    EXPECT_EQ(iphelper::carry_row_decisions(fresh, empty), 0u);
}

TEST(OwnerRowCarry, ACarriedDecisionFromAnOlderEpochIsDecidedAgain)
{
    fixture f;
    table_t previous;
    previous[1] = make_owner(5, 100);
    EXPECT_EQ(f.route(*previous[1]).port, 1000);

    table_t fresh;
    fresh[1] = make_owner(5, 100);
    EXPECT_EQ(iphelper::carry_row_decisions(fresh, previous), 1u);

    f.epoch = 7; // a rule was added at runtime after the decision
    f.parent_known = false;
    EXPECT_EQ(f.route(*fresh[1]).port, 1001) << "the epoch differs: the carried value is ignored";
    EXPECT_EQ(f.walks, 2);
}

TEST(OwnerRowCache, TheThirtyTwoBitEpochAndRuleCodeAreStoredInFull)
{
    // Proxy index 70000 and epoch 0x12345678 need more than 16 bits each; a 16-bit code or
    // epoch would refuse to cache the rule or store the epoch truncated.
    std::multimap<std::size_t, std::wstring> names{ { 70000, L"CODEX" } };
    std::vector<std::wstring> excludes;
    std::vector<bool> include_children(70001, false);
    include_children[70000] = true;
    const owner_match_rules rules{ names, excludes, false, 9999, &include_children, 0x12345678u };

    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";

    int walks = 0;
    const auto walk = [&](const network_process&, std::vector<inheritance_ancestor>& out)
    {
        ++walks;
        out.push_back({ 1, L"CODEX.EXE", L"C:\\C\\CODEX.EXE" });
    };
    const auto first = select_proxy_port(rules, owner, target, walk, ignore, ignore);
    const auto second = select_proxy_port(rules, owner, target, walk, ignore, ignore);

    EXPECT_EQ(first.port, static_cast<std::uint16_t>(1000 + 70000));
    EXPECT_EQ(second.port, static_cast<std::uint16_t>(1000 + 70000));
    EXPECT_EQ(walks, 1);
    EXPECT_EQ(owner.selected_rule.load(), (0x12345678ull << selected_rule_epoch_shift) |
        (70000ull + network_process::rule_proxy_base));
    EXPECT_EQ(owner.selected_rule.load() & selected_rule_code_mask, 70002u);
    EXPECT_EQ(owner.selected_rule.load() >> selected_rule_epoch_shift, 0x12345678u);
}

TEST(OwnerRowCache, AnEpochThatDiffersOnlyAbove16BitsIsStale)
{
    // Epochs 1 and 0x10001 are equal in their low 16 bits: with a 16-bit epoch the first
    // decision would be accepted again after 65,536 configuration changes.
    fixture f;
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";
    f.epoch = 1;
    EXPECT_EQ(f.route(owner).port, 1000);
    EXPECT_EQ(f.walks, 1);
    f.parent_known = false;
    f.epoch = 0x10001;
    EXPECT_EQ(f.route(owner).port, 1001) << "decided again: the catch-all, since the parent is not known";
    EXPECT_EQ(f.walks, 2);
}

namespace
{
    /// route_owner() as the router calls it while inheritance is active.
    proxy_port_result route_with_epoch(fixture& f, network_process& owner)
    {
        return route_owner<owner_transport::tcp, owner_family::ipv6>(owner,
            [&] { return f.route(owner); },
            [&] { return std::optional<std::uint32_t>{ f.epoch }; });
    }

    /// route_owner() as the router calls it without inheritance.
    proxy_port_result route_without_epoch(fixture& f, network_process& owner)
    {
        return route_owner<owner_transport::tcp, owner_family::ipv6>(owner, [&] { return f.route(owner); },
            [] { return std::optional<std::uint32_t>{}; });
    }
}

TEST(OwnerRowCache, ABypassingConnectionIsDecidedAgainAfterARuntimeChange)
{
    fixture f;
    f.names = { { 0, L"CODEX" } };
    f.include_children = { true };
    f.parent_known = false; // NODE has no inheriting ancestor and no rule: it bypasses
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";

    EXPECT_EQ(static_cast<int>(route_with_epoch(f, owner).action), static_cast<int>(proxy_port_action::none));
    EXPECT_TRUE(owner.bypass_tcp);
    EXPECT_EQ(f.walks, 1);

    // Same epoch: the cached bypass applies without a new selection.
    EXPECT_EQ(static_cast<int>(route_with_epoch(f, owner).action), static_cast<int>(proxy_port_action::none));
    EXPECT_EQ(f.walks, 1);

    // A catch-all rule is added while the router runs.
    f.names.emplace(1, L"");
    f.include_children = { true, false };
    f.epoch = 1;
    const auto after = route_with_epoch(f, owner);
    EXPECT_EQ(static_cast<int>(after.action), static_cast<int>(proxy_port_action::proxy));
    EXPECT_EQ(after.port, 1001);
    EXPECT_FALSE(owner.bypass_tcp);
}

TEST(OwnerRowCache, AnExcludedConnectionIsDecidedAgainWhenTheExclusionIsRemoved)
{
    fixture f;
    f.excludes.push_back(L"NODE");
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";
    EXPECT_EQ(static_cast<int>(route_with_epoch(f, owner).action), static_cast<int>(proxy_port_action::none));
    EXPECT_TRUE(owner.excluded);

    f.excludes.clear();
    f.epoch = 1;
    EXPECT_EQ(route_with_epoch(f, owner).port, 1000);
    EXPECT_FALSE(owner.excluded);
}

TEST(OwnerRowCache, ABypassFlagFromBeforeInheritanceStartedIsDecidedAgain)
{
    // The flag was set by the plain first-match path: no epoch was stored with it.
    fixture f;
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";
    owner.bypass_tcp = true;
    EXPECT_EQ(route_with_epoch(f, owner).port, 1000);
    EXPECT_FALSE(owner.bypass_tcp);
}

TEST(OwnerRowCache, WithoutInheritanceACachedFlagIsNeverReevaluated)
{
    fixture f;
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";
    owner.bypass_tcp = true;
    EXPECT_EQ(static_cast<int>(route_without_epoch(f, owner).action), static_cast<int>(proxy_port_action::none));
    EXPECT_TRUE(owner.bypass_tcp);
    EXPECT_EQ(f.walks, 0);
    EXPECT_EQ(owner.selected_rule.load(), network_process::rule_unset);
}

TEST(OwnerRowCache, WhenTheAncestryCannotBeReadTheCatchAllStaysLast)
{
    // Catch-all first in the configuration, a rule that matches NODE itself after it.
    std::multimap<std::size_t, std::wstring> names{ { 0, L"" }, { 1, L"NODE" } };
    std::vector<std::wstring> excludes;
    std::vector<bool> include_children{ false, true };
    const owner_match_rules rules{ names, excludes, false, 9999, &include_children, 0 };

    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";

    const auto throwing = [](const network_process&, std::vector<inheritance_ancestor>&)
    {
        throw std::bad_alloc();
    };
    // The plain first-match loop would route NODE through the catch-all (proxy 0).
    EXPECT_EQ(select_proxy_port(rules, owner, target).port, 1000) << "plain first match: the catch-all wins";
    network_process other;
    other.id = 6;
    other.name = L"OTHER.EXE";
    other.path_name = L"C:\\O\\OTHER.EXE";
    EXPECT_THROW((void)select_proxy_port(rules, other, target, throwing, ignore, ignore), std::bad_alloc);
    EXPECT_EQ(select_proxy_port_without_ancestors(rules, other, target).port, 1000)
        << "an owner no rule matches directly falls to the catch-all";
    EXPECT_EQ(select_proxy_port_without_ancestors(rules, owner, target).port, 1001)
        << "a rule that matches the owner itself wins over the catch-all";
}

TEST(OwnerRowCarry, TheCarryIsSkippedUntilADecisionHasBeenStored)
{
    iphelper::reset_row_decision_carry();

    table_t previous;
    previous[1] = make_owner(5, 100);
    previous[1]->selected_rule.store(network_process::rule_proxy_base, std::memory_order_relaxed);

    table_t fresh;
    fresh[1] = make_owner(5, 100);

    EXPECT_FALSE(iphelper::any_row_decision_stored());
    EXPECT_EQ(iphelper::apply_row_decision_carry(fresh, previous), 0u)
        << "no walk and no copy when inheritance has stored no decision";
    EXPECT_EQ(fresh[1]->selected_rule.load(), 0u);
    EXPECT_EQ(iphelper::row_decisions_carried.load(), 0u);

    // The same tables, after a decision has been stored, are carried.
    iphelper::note_row_decision_stored();
    EXPECT_EQ(iphelper::apply_row_decision_carry(fresh, previous), 1u);
    EXPECT_EQ(fresh[1]->selected_rule.load(), network_process::rule_proxy_base);
    EXPECT_EQ(iphelper::row_decisions_carried.load(), 1u);

    iphelper::reset_row_decision_carry();
    EXPECT_FALSE(iphelper::any_row_decision_stored());
    EXPECT_EQ(iphelper::row_decisions_carried.load(), 0u);
}

TEST(OwnerRowCache, AnInheritedSelectionArmsTheCarryAndTheOffPathDoesNot)
{
    iphelper::reset_row_decision_carry();
    fixture f;
    network_process owner;
    owner.id = 5;
    owner.name = L"NODE.EXE";
    owner.path_name = L"C:\\N\\NODE.EXE";
    EXPECT_EQ(f.route(owner).port, 1000);
    EXPECT_TRUE(iphelper::any_row_decision_stored());

    iphelper::reset_row_decision_carry();
    network_process plain;
    plain.id = 6;
    plain.name = L"NODE.EXE";
    plain.path_name = L"C:\\N\\NODE.EXE";
    std::multimap<std::size_t, std::wstring> names{ { 0, L"NODE" } };
    std::vector<std::wstring> excludes;
    const owner_match_rules off{ names, excludes, false, 9999, nullptr };
    (void)select_proxy_port(off, plain, target);
    EXPECT_FALSE(iphelper::any_row_decision_stored()) << "a direct 2.9.0 selection does not arm the carry";
}
