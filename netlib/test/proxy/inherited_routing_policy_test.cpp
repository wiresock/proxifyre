// Rule selection with child-process inheritance (inherited_routing_policy.h) and the shared entry
// test match_app_entry() (app_match_pattern.h).
//
// Order: a direct match on the owner, then the nearest ancestor that is routed by a rule with
// includeChildren (the first rule matching it; an excluded ancestor breaks the chain there), then
// the catch-all. Inheritance follows process instances (the ancestors the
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
    using proxy::match_exclusion_entry;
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
        const std::wstring& path, const std::vector<inheritance_ancestor>& chain,
        const std::vector<std::wstring>& excluded = {})
    {
        decision d;
        d.match = select_rule_with_inheritance(names, include_children, excluded, name, path,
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

TEST(InheritedRoutingPolicyTest, AnAncestorRoutedByAnEarlierRuleDoesNotPassItsChildrenToALaterRule)
{
    // Rule 0 ["codex"] -> proxy 0 (no includeChildren); rule 1 ["codex"] with includeChildren is
    // shadowed for codex itself, so it must not take codex's children either.
    const auto names = rules({ { 0, L"CODEX" }, { 1, L"CODEX" }, { 2, L"" } });
    const auto d = decide(names, { false, true, false }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::catch_all) << "the child is on neither rule 0 nor rule 1";
    EXPECT_EQ(d.match.proxy_id, 2u);
    EXPECT_FALSE(d.match.chain_broken);

    // Codex itself is routed by rule 0 (a direct match), as the validator says.
    const auto self = decide(names, { false, true, false }, L"CODEX.EXE",
        L"C:\\USERS\\U\\APPDATA\\LOCAL\\PROGRAMS\\CODEX\\CODEX.EXE", codex_chain);
    EXPECT_EQ(self.match.kind, rule_match_kind::direct);
    EXPECT_EQ(self.match.proxy_id, 0u);

    // Without a catch-all the child is not proxied.
    const auto without = decide(rules({ { 0, L"CODEX" }, { 1, L"CODEX" } }), { false, true }, L"NODE.EXE",
        L"C:\\N\\NODE.EXE", codex_chain);
    EXPECT_EQ(without.match.kind, rule_match_kind::none);
}

TEST(InheritedRoutingPolicyTest, ThePathRuleVariantOfAShadowedIncludeChildrenRule)
{
    // Rule 0 is a folder pattern that covers codex; rule 1 names codex with includeChildren.
    const auto names = rules({ { 0, L"C:\\USERS\\**" }, { 1, L"CODEX" } });
    const auto d = decide(names, { false, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);
    EXPECT_EQ(d.match.kind, rule_match_kind::none);

    // The same rules with includeChildren on the first one: it takes the children.
    const auto first = decide(names, { true, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);
    EXPECT_EQ(first.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(first.match.proxy_id, 0u);
    EXPECT_EQ(first.match.ancestor_index, 2u);
}

TEST(InheritedRoutingPolicyTest, TheWalkContinuesPastAnAncestorRoutedByARuleWithoutIncludeChildren)
{
    // pwsh is routed by rule 0 (no includeChildren) and also matched by rule 2 (includeChildren,
    // shadowed). The walk goes on to codex, whose rule 1 passes its children on.
    const auto names = rules({ { 0, L"PWSH" }, { 1, L"CODEX" }, { 2, L"PWSH" } });
    const auto d = decide(names, { false, true, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain);

    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.proxy_id, 1u);
    EXPECT_EQ(d.match.ancestor_index, 2u);
}

TEST(InheritedRoutingPolicyTest, AnExcludedAncestorStillBreaksTheChainBeforeAShadowedRule)
{
    const auto names = rules({ { 0, L"PWSH" }, { 1, L"CODEX" } });
    const auto d = decide(names, { false, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"PWSH" });
    EXPECT_EQ(d.match.kind, rule_match_kind::none);
    EXPECT_TRUE(d.match.chain_broken);
    EXPECT_EQ(d.match.ancestor_index, 1u);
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

// ---------------------------------------------------------------------------------------------
// Exclusions break the inheritance chain.

TEST(InheritedRoutingPolicyTest, AnExcludedAncestorBreaksTheChain)
{
    // node <- cmd <- pwsh <- codex <- explorer. pwsh is excluded: codex, further up, is not
    // inherited from, and without a catch-all the owner is not proxied.
    const auto names = rules({ { 0, L"CODEX" } });
    const auto d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"PWSH" });

    EXPECT_EQ(d.match.kind, rule_match_kind::none);
    EXPECT_TRUE(d.match.chain_broken);
    EXPECT_EQ(d.match.ancestor_index, 1u) << "the excluded ancestor";
    EXPECT_EQ(d.ancestor_calls, 1);
}

TEST(InheritedRoutingPolicyTest, AnExcludedAncestorFallsThroughToTheCatchAll)
{
    const auto names = rules({ { 0, L"CODEX" }, { 1, L"" } });
    const auto d = decide(names, { true, false }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"PWSH" });

    EXPECT_EQ(d.match.kind, rule_match_kind::catch_all);
    EXPECT_EQ(d.match.proxy_id, 1u);
    EXPECT_TRUE(d.match.chain_broken);
}

TEST(InheritedRoutingPolicyTest, AMatchNearerThanTheExcludedAncestorStillInherits)
{
    // The chain is walked nearest first: pwsh matches a rule before codex's excluded ancestor
    // is reached (explorer is the excluded one, above codex).
    const auto names = rules({ { 0, L"CODEX" }, { 1, L"PWSH" } });
    auto d = decide(names, { true, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"EXPLORER" });
    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.proxy_id, 1u);
    EXPECT_FALSE(d.match.chain_broken);

    // An exclusion above the matching ancestor does not matter either.
    d = decide(rules({ { 0, L"CODEX" } }), { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"EXPLORER" });
    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_EQ(d.match.ancestor_index, 2u);
    EXPECT_FALSE(d.match.chain_broken);
}

TEST(InheritedRoutingPolicyTest, AnExcludedAncestorDoesNotInheritItself)
{
    // codex is both matched by an includeChildren rule and excluded: the exclusion wins (as for
    // a socket owner), so it neither inherits nor lets anything above it inherit.
    const auto names = rules({ { 0, L"CODEX" } });
    const auto d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"CODEX" });

    EXPECT_EQ(d.match.kind, rule_match_kind::none);
    EXPECT_TRUE(d.match.chain_broken);
    EXPECT_EQ(d.match.ancestor_index, 2u);
}

TEST(InheritedRoutingPolicyTest, AnExclusionOfTheNearestAncestorBreaksBeforeAnything)
{
    const auto names = rules({ { 0, L"CMD" }, { 1, L"CODEX" } });
    const auto d = decide(names, { true, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain,
        { L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE" });

    EXPECT_EQ(d.match.kind, rule_match_kind::none);
    EXPECT_TRUE(d.match.chain_broken);
    EXPECT_EQ(d.match.ancestor_index, 0u);
}

TEST(InheritedRoutingPolicyTest, AnExclusionOfAProcessInOtherChainsOnlyAffectsItsOwnChain)
{
    // The exclusion names PWSH; a chain without pwsh inherits as usual.
    const auto names = rules({ { 0, L"CODEX" } });
    const std::vector<inheritance_ancestor> chain{
        ancestor(400, L"CMD.EXE", L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE"),
        ancestor(200, L"CODEX.EXE", L"C:\\TOOLS\\CODEX.EXE"),
    };
    const auto d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", chain, { L"PWSH" });
    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_FALSE(d.match.chain_broken);
}

TEST(InheritedRoutingPolicyTest, ExclusionPatternsAndUnknownAncestorPaths)
{
    const auto names = rules({ { 0, L"CODEX" } });
    // A path pattern excludes an ancestor by its whole path.
    auto d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"C:\\WINDOWS\\SYSTEM32\\**" });
    EXPECT_TRUE(d.match.chain_broken);
    EXPECT_EQ(d.match.kind, rule_match_kind::none);

    // An ancestor whose path is unknown can only be excluded by a name entry; a path entry cannot
    // break the chain there.
    const std::vector<inheritance_ancestor> no_path{ ancestor(300, L"PWSH.EXE"), ancestor(200, L"CODEX.EXE") };
    d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", no_path, { L"C:\\PROGRAM FILES\\POWERSHELL\\" });
    EXPECT_FALSE(d.match.chain_broken);
    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", no_path, { L"PWSH" });
    EXPECT_TRUE(d.match.chain_broken);
    EXPECT_EQ(d.match.kind, rule_match_kind::none);
}

TEST(InheritedRoutingPolicyTest, WithoutAnExclusionNothingIsBroken)
{
    const auto names = rules({ { 0, L"CODEX" } });
    const auto d = decide(names, { true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"UNRELATED", L"" });
    EXPECT_EQ(d.match.kind, rule_match_kind::inherited);
    EXPECT_FALSE(d.match.chain_broken);
}

TEST(InheritedRoutingPolicyTest, ADirectMatchNeverConsultsTheChain)
{
    // The owner's own exclusion is handled before (owner_eligible_for_match); a direct match
    // never walks the ancestors, so an excluded ancestor is irrelevant to it.
    const auto names = rules({ { 0, L"NODE" }, { 1, L"CODEX" } });
    const auto d = decide(names, { false, true }, L"NODE.EXE", L"C:\\N\\NODE.EXE", codex_chain, { L"PWSH" });
    EXPECT_EQ(d.match.kind, rule_match_kind::direct);
    EXPECT_EQ(d.ancestor_calls, 0);
    EXPECT_FALSE(d.match.chain_broken);
}

// ---------------------------------------------------------------------------------------------
// match_exclusion_entry(): the test the router applied inline before it was extracted.

namespace
{
    /// The expression owner_eligible_for_match() used before match_exclusion_entry() existed
    /// (2.9.0), kept verbatim as the reference.
    bool legacy_exclusion_test(const std::wstring& excluded_entry, const std::wstring& name, const std::wstring& path)
    {
        return !excluded_entry.empty() &&
            (proxy::is_path_match_pattern(excluded_entry)
                ? proxy::match_path_pattern(excluded_entry, path)
                : (excluded_entry.find_first_of(L"\\/") != std::wstring::npos)
                    ? (path.find(excluded_entry) != std::wstring::npos)
                    : (name.find(excluded_entry) != std::wstring::npos));
    }
}

TEST(MatchExclusionEntryTest, EqualsTheInlineTestOfEarlierReleasesForEveryCombination)
{
    const std::vector<std::wstring> entries{ L"", L"CHROME", L"CHROME.EXE", L"EXE", L"C:\\TOOLS\\", L"C:/TOOLS/",
        L"\\TOOLS\\", L"C:\\TOOLS\\**", L"C:\\*\\CHROME.EXE", L"**\\CHROME*.EXE", L"C:\\TOOLS\\CHROME?.EXE",
        L"\\\\?\\UNC\\SERVER\\", L"CODEX", L"*", L"?", L"C:\\" };
    const std::vector<std::pair<std::wstring, std::wstring>> processes{
        { L"CHROME.EXE", L"C:\\TOOLS\\CHROME.EXE" }, { L"CHROME_PROXY.EXE", L"C:\\TOOLS\\SUB\\CHROME_PROXY.EXE" },
        { L"CHROME.EXE", L"" }, { L"SVCHOST", L"" }, { L"NODE.EXE", L"\\\\SERVER\\SHARE\\NODE.EXE" },
        { L"CODEX.EXE", L"C:\\USERS\\U\\CODEX.EXE" }, { L"A", L"C:\\A" }, { L"", L"" } };
    int compared = 0;
    for (const auto& entry : entries)
    {
        for (const auto& [name, path] : processes)
        {
            SCOPED_TRACE(::testing::Message() << "entry=" << std::string(entry.begin(), entry.end())
                << " name=" << std::string(name.begin(), name.end()));
            EXPECT_EQ(match_exclusion_entry(entry, name, path), legacy_exclusion_test(entry, name, path));
            ++compared;
        }
    }
    EXPECT_EQ(compared, 16 * 8);
}

TEST(MatchExclusionEntryTest, NameEntriesAreSubstringsAndPathEntriesNeedAPath)
{
    EXPECT_TRUE(match_exclusion_entry(L"CHROME", L"CHROME_PROXY.EXE", L"C:\\X\\CHROME_PROXY.EXE"));
    EXPECT_FALSE(match_exclusion_entry(L"", L"CHROME.EXE", L"C:\\CHROME.EXE")) << "an empty entry excludes nothing";
    EXPECT_TRUE(match_exclusion_entry(L"C:\\X\\", L"A.EXE", L"C:\\X\\A.EXE"));
    EXPECT_FALSE(match_exclusion_entry(L"C:\\X\\", L"A.EXE", L"")) << "unknown path";
    EXPECT_TRUE(match_exclusion_entry(L"C:\\X\\**", L"A.EXE", L"C:\\X\\SUB\\A.EXE"));
}
