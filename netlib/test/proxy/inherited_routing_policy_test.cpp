// Rule selection with child-process inheritance (inherited_routing_policy.h) and the shared entry
// test match_app_entry() (app_match_pattern.h).
//
// Order: a direct match on the owner, then the nearest ancestor matched by a rule with
// includeChildren, then the catch-all. Inheritance follows process instances (the ancestors the
// caller supplies), never names alone. owner_routing_policy_test.cpp covers the router-facing
// select_proxy_port() overload with exclusions and limited mode on Windows.
//
// The headers have no Windows dependencies, so this file also builds outside the Windows test
// project (see netlib/test/portable/run-portable-tests.sh).

#include "pch.h"
#include "../../src/proxy/inherited_routing_policy.h"

#include <cstddef>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace
{
    using proxy::inheritance_ancestor;
    using proxy::match_app_entry;
    using proxy::rule_match;
    using proxy::rule_match_kind;
    using proxy::select_rule_with_inheritance;

    using names_t = std::multimap<std::size_t, std::wstring>;

    /// Entries as the router stores them: by proxy index, upper-cased, '/' normalized.
    names_t rules(std::initializer_list<std::pair<std::size_t, std::wstring>> entries)
    {
        names_t names;
        for (const auto& [proxy_id, entry] : entries)
            names.emplace(proxy_id, entry);
        return names;
    }

    inheritance_ancestor ancestor(const std::uint32_t pid, const std::wstring& name, const std::wstring& path = {})
    {
        return { pid, name, path };
    }

    struct decision
    {
        rule_match match;
        std::vector<inheritance_ancestor> ancestors;
        int ancestor_calls{};
    };

    decision decide(const names_t& names, const std::vector<bool>& include_children, const std::wstring& name,
        const std::wstring& path, const std::vector<inheritance_ancestor>& chain)
    {
        decision d;
        d.match = select_rule_with_inheritance(names, include_children, name, path,
            [&](std::vector<inheritance_ancestor>& out)
            {
                ++d.ancestor_calls;
                out = chain;
            },
            d.ancestors);
        return d;
    }

    const std::vector<inheritance_ancestor> codex_chain{
        ancestor(400, L"CMD.EXE", L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE"),
        ancestor(300, L"PWSH.EXE", L"C:\\PROGRAM FILES\\POWERSHELL\\7\\PWSH.EXE"),
        ancestor(200, L"CODEX.EXE", L"C:\\USERS\\U\\APPDATA\\LOCAL\\PROGRAMS\\CODEX\\CODEX.EXE"),
        ancestor(100, L"EXPLORER.EXE", L"C:\\WINDOWS\\EXPLORER.EXE"),
    };
}

TEST(MatchAppEntryTest, NameEntriesAreAnchoredToTheFileName)
{
    EXPECT_TRUE(match_app_entry(L"NODE", L"NODE.EXE", L"C:\\N\\NODE.EXE"));
    EXPECT_TRUE(match_app_entry(L"NODE.EXE", L"NODE.EXE", L"C:\\N\\NODE.EXE"));
    EXPECT_FALSE(match_app_entry(L"NODE", L"EVILNODE.EXE", L"C:\\N\\EVILNODE.EXE"));
    EXPECT_FALSE(match_app_entry(L"NODE", L"NODEJS.EXE", L"C:\\N\\NODEJS.EXE"));
    EXPECT_FALSE(match_app_entry(L"", L"NODE.EXE", L"C:\\N\\NODE.EXE"));
}

TEST(MatchAppEntryTest, PathEntriesAndPatterns)
{
    EXPECT_TRUE(match_app_entry(L"\\NODEJS\\", L"NODE.EXE", L"C:\\PROGRAM FILES\\NODEJS\\NODE.EXE"));
    EXPECT_FALSE(match_app_entry(L"\\NODEJS\\", L"NODE.EXE", L""));
    EXPECT_TRUE(match_app_entry(L"C:\\USERS\\*\\APPDATA\\**", L"A.EXE", L"C:\\USERS\\U\\APPDATA\\X\\A.EXE"));
    EXPECT_FALSE(match_app_entry(L"C:\\USERS\\*\\APPDATA\\**", L"A.EXE", L"D:\\USERS\\U\\APPDATA\\X\\A.EXE"));
    // A path pattern never matches an owner without a path (a service named by its tag).
    EXPECT_FALSE(match_app_entry(L"**\\A.EXE", L"A.EXE", L"A.EXE"));
}

TEST(InheritedRoutingPolicyTest, AnAncestorRuleWithIncludeChildrenRoutesTheDescendant)
{
    const auto names = rules({ { 0, L"CODEX" }, { 1, L"" } });
    const auto d = decide(names, { true, false }, L"NODE.EXE", L"C:\\PROGRAM FILES\\NODEJS\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.proxy_id, 0u);
    EXPECT_EQ(d.match.ancestor_index, 2u);
    ASSERT_NE(d.match.entry, nullptr);
    EXPECT_EQ(*d.match.entry, L"CODEX");
    EXPECT_EQ(d.ancestors[d.match.ancestor_index].pid, 200u);
    EXPECT_EQ(d.ancestor_calls, 1);
}

TEST(InheritedRoutingPolicyTest, WithoutIncludeChildrenTheCatchAllDecides)
{
    const auto names = rules({ { 0, L"CODEX" }, { 1, L"" } });
    const auto d = decide(names, { false, false }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::catch_all);
    EXPECT_EQ(d.match.proxy_id, 1u);
    // No rule can inherit, so the ancestry is never computed.
    EXPECT_EQ(d.ancestor_calls, 0);
}

TEST(InheritedRoutingPolicyTest, ADirectMatchWinsOverAnInheritedOne)
{
    // node has its own rule (proxy 1) after codex's rule (proxy 0).
    const auto names = rules({ { 0, L"CODEX" }, { 1, L"NODE" } });
    const auto d = decide(names, { true, false }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::direct);
    EXPECT_EQ(d.match.proxy_id, 1u);
    EXPECT_EQ(d.ancestor_calls, 0);
}

TEST(InheritedRoutingPolicyTest, TheNearestMatchedAncestorDecides)
{
    // pwsh (nearer) and codex (further) both have includeChildren rules; rule order does not
    // matter between ancestors, distance does.
    const auto names = rules({ { 0, L"CODEX" }, { 1, L"PWSH" } });
    const auto d = decide(names, { true, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.proxy_id, 1u);
    EXPECT_EQ(d.match.ancestor_index, 1u);
}

TEST(InheritedRoutingPolicyTest, RuleOrderDecidesForOneAncestor)
{
    const auto names = rules({ { 0, L"\\CODEX\\" }, { 1, L"CODEX" } });
    const auto d = decide(names, { true, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.proxy_id, 0u);
}

TEST(InheritedRoutingPolicyTest, OnlyRulesWithIncludeChildrenAreInherited)
{
    // pwsh's rule does not include children; codex's does, further up.
    const auto names = rules({ { 0, L"PWSH" }, { 1, L"CODEX" } });
    const auto d = decide(names, { false, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.proxy_id, 1u);
    EXPECT_EQ(d.match.ancestor_index, 2u);
}

TEST(InheritedRoutingPolicyTest, ACatchAllEntryIsNeverInherited)
{
    // Proxy 0 includes children but its only entry is the catch-all; proxy 1 is a plain rule.
    const auto names = rules({ { 0, L"" }, { 1, L"OTHER" } });
    const auto d = decide(names, { true, false }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::catch_all);
    EXPECT_EQ(d.match.proxy_id, 0u);
    EXPECT_EQ(d.ancestor_calls, 0);
    EXPECT_FALSE(proxy::any_rule_includes_children(names, { true, false }));
}

TEST(InheritedRoutingPolicyTest, AnInheritedMatchWinsOverACatchAllThatIsNotLast)
{
    // The first-match loop without inheritance would pick the catch-all at its position; with
    // inheritance active the catch-all is the last resort.
    const auto names = rules({ { 0, L"" }, { 1, L"CODEX" } });
    const auto d = decide(names, { false, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.proxy_id, 1u);
}

TEST(InheritedRoutingPolicyTest, PathPatternsMatchAncestorPaths)
{
    const auto names = rules({ { 0, L"C:\\USERS\\*\\APPDATA\\LOCAL\\PROGRAMS\\CODEX\\**" } });
    auto d = decide(names, { true }, L"GIT.EXE", L"C:\\PROGRAM FILES\\GIT\\GIT.EXE", codex_chain);
    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.ancestor_index, 2u);

    // An ancestor whose path is unknown (an exited process the ETW image path could not be
    // converted for) matches name entries only.
    const std::vector<inheritance_ancestor> no_path{ ancestor(200, L"CODEX.EXE") };
    d = decide(names, { true }, L"GIT.EXE", L"C:\\PROGRAM FILES\\GIT\\GIT.EXE", no_path);
    EXPECT_EQ(d.match.kind, rule_match_kind::none);
    d = decide(rules({ { 0, L"CODEX" } }), { true }, L"GIT.EXE", L"C:\\PROGRAM FILES\\GIT\\GIT.EXE", no_path);
    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
}

TEST(InheritedRoutingPolicyTest, InheritanceIsPerInstanceNotPerName)
{
    // The same node.exe started by something other than codex does not inherit.
    const auto names = rules({ { 0, L"CODEX" } });
    const std::vector<inheritance_ancestor> other_chain{
        ancestor(700, L"CMD.EXE", L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE"),
        ancestor(100, L"EXPLORER.EXE", L"C:\\WINDOWS\\EXPLORER.EXE"),
    };
    const auto d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", other_chain);
    EXPECT_EQ(d.match.kind, rule_match_kind::none);
    EXPECT_EQ(d.ancestor_calls, 1);
}

TEST(InheritedRoutingPolicyTest, NoAncestorsMeansNoInheritance)
{
    const auto names = rules({ { 0, L"CODEX" } });
    const auto d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", {});
    EXPECT_EQ(d.match.kind, rule_match_kind::none);
}

TEST(InheritedRoutingPolicyTest, IncludeChildrenFlagsBeyondTheVectorAreOff)
{
    EXPECT_FALSE(proxy::proxy_includes_children({}, 0));
    EXPECT_FALSE(proxy::proxy_includes_children({ true }, 1));
    EXPECT_TRUE(proxy::proxy_includes_children({ false, true }, 1));

    const auto names = rules({ { 0, L"PWSH" }, { 3, L"CODEX" } });
    EXPECT_FALSE(proxy::any_rule_includes_children(names, { false, false }));
    EXPECT_TRUE(proxy::any_rule_includes_children(names, { false, false, false, true }));
    const auto d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);
    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.proxy_id, 0u);
}

TEST(InheritedRoutingPolicyTest, WithoutInheritanceTheOrderEqualsTheFirstMatchLoopWhenTheCatchAllIsLast)
{
    // Golden comparison against the 2.9.0 first-match loop for configurations whose catch-all
    // is last (the validated layout): with no includeChildren rule the decision is identical.
    const std::vector<names_t> configurations{
        rules({ { 0, L"CHROME" }, { 1, L"\\TOOLS\\" }, { 2, L"" } }),
        rules({ { 0, L"C:\\GAMES\\**" }, { 1, L"NODE" } }),
        rules({ { 0, L"NODE" }, { 0, L"GIT" }, { 1, L"NODE" }, { 2, L"" } }),
        rules({ { 0, L"" } }),
    };
    const std::vector<std::pair<std::wstring, std::wstring>> owners{
        { L"CHROME.EXE", L"C:\\PROGRAM FILES\\CHROME\\CHROME.EXE" },
        { L"NODE.EXE", L"C:\\TOOLS\\NODE.EXE" },
        { L"GIT.EXE", L"C:\\GIT\\GIT.EXE" },
        { L"X.EXE", L"C:\\GAMES\\X\\X.EXE" },
        { L"SVC", L"SVC" },
    };

    for (const auto& names : configurations)
    {
        for (const auto& [name, path] : owners)
        {
            rule_match first{};
            for (const auto& [proxy_id, entry] : names)
            {
                if (entry.empty() || match_app_entry(entry, name, path))
                {
                    first = { entry.empty() ? rule_match_kind::catch_all : rule_match_kind::direct, proxy_id };
                    break;
                }
            }
            const auto d = decide(names, {}, name, path, codex_chain);
            EXPECT_EQ(d.match.kind, first.kind);
            EXPECT_EQ(d.match.proxy_id, first.proxy_id);
            EXPECT_EQ(d.ancestor_calls, 0);
        }
    }
}
