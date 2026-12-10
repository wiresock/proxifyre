// Process tree for child-process inheritance (process_tree.h).
//
// The tree is keyed by (PID, creation time) so that PID reuse cannot attach a child to an
// unrelated process, keeps exited processes as tombstones so late children still resolve their
// ancestry (beyond the TTL for as long as a descendant references them), and is bounded in size. These tests drive it with scripted
// starts and exits; process_tree_tracker.h feeds the same calls from ETW, a snapshot, and
// synchronous queries on Windows.
//
// The header has no Windows dependencies, so this file also builds outside the Windows test
// project (see netlib/test/portable/run-portable-tests.sh).

#include "pch.h"
#include "../../src/iphelper/process_tree.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <vector>

namespace
{
    using iphelper::ancestry_stop;
    using iphelper::device_drive_mapping;
    using iphelper::nt_path_to_win32;
    using iphelper::process_start_record;
    using iphelper::process_tree;
    using namespace std::chrono_literals;

    const process_tree::clock::time_point t0{};

    process_start_record proc(const std::uint32_t pid, const std::uint64_t create_time, const std::uint32_t parent,
        const std::wstring& name, const std::wstring& path = {})
    {
        return { pid, create_time, parent, name, path };
    }

    std::vector<std::uint32_t> pids(const iphelper::process_ancestry& ancestry)
    {
        std::vector<std::uint32_t> result;
        for (const auto& a : ancestry.ancestors)
            result.push_back(a.pid);
        return result;
    }

    /// explorer (100) -> codex (200) -> pwsh (300) -> cmd (400) -> node (500)
    void add_codex_chain(process_tree& tree)
    {
        tree.record_start(proc(4, 1, 0, L"SYSTEM"), t0);
        tree.record_start(proc(100, 10, 4, L"EXPLORER.EXE", L"C:\\WINDOWS\\EXPLORER.EXE"), t0);
        tree.record_start(proc(200, 20, 100, L"CODEX.EXE", L"C:\\USERS\\U\\APPDATA\\LOCAL\\CODEX\\CODEX.EXE"), t0);
        tree.record_start(proc(300, 30, 200, L"PWSH.EXE", L"C:\\PROGRAM FILES\\POWERSHELL\\7\\PWSH.EXE"), t0);
        tree.record_start(proc(400, 40, 300, L"CMD.EXE", L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE"), t0);
        tree.record_start(proc(500, 50, 400, L"NODE.EXE", L"C:\\PROGRAM FILES\\NODEJS\\NODE.EXE"), t0);
    }
}

TEST(ProcessTreeTest, AncestorsAreNearestFirstUpToTheRoot)
{
    process_tree tree;
    add_codex_chain(tree);

    const auto ancestry = tree.ancestors_of(500);
    EXPECT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 400, 300, 200, 100, 4 }));
    EXPECT_EQ(ancestry.stop, ancestry_stop::root);
    ASSERT_EQ(ancestry.ancestors.size(), 5u);
    EXPECT_EQ(ancestry.ancestors[2].name, L"CODEX.EXE");
    EXPECT_EQ(ancestry.ancestors[2].path, L"C:\\USERS\\U\\APPDATA\\LOCAL\\CODEX\\CODEX.EXE");
    EXPECT_FALSE(ancestry.ancestors[2].exited);
}

TEST(ProcessTreeTest, UnknownOwnerAndUnknownParentAreReported)
{
    process_tree tree;
    EXPECT_EQ(tree.ancestors_of(42).stop, ancestry_stop::owner_unknown);

    tree.record_start(proc(500, 50, 400, L"NODE.EXE"), t0);
    const auto ancestry = tree.ancestors_of(500);
    EXPECT_TRUE(ancestry.ancestors.empty());
    EXPECT_EQ(ancestry.stop, ancestry_stop::parent_unknown);
    EXPECT_EQ(ancestry.missing_parent_pid, 400u);
    EXPECT_EQ(ancestry.missing_parent_child_create_time, 50u);
}

TEST(ProcessTreeTest, DeadIntermediatesStillLinkTheChainWhileTheirTombstonesLast)
{
    process_tree tree;
    add_codex_chain(tree);

    // The pwsh and cmd wrappers exit right after starting node.
    tree.record_exit(300, 30, 55, t0 + 1s);
    tree.record_exit(400, 40, 56, t0 + 1s);

    auto ancestry = tree.ancestors_of(500);
    EXPECT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 400, 300, 200, 100, 4 }));
    EXPECT_TRUE(ancestry.ancestors[0].exited);
    EXPECT_TRUE(ancestry.ancestors[1].exited);
    EXPECT_FALSE(ancestry.ancestors[2].exited);
    EXPECT_EQ(tree.stats().tombstones, 2u);

    // A child started by node after the wrappers exited also resolves.
    tree.record_start(proc(600, 60, 500, L"GIT.EXE"), t0 + 2s);
    EXPECT_EQ(pids(tree.ancestors_of(600)), (std::vector<std::uint32_t>{ 500, 400, 300, 200, 100, 4 }));

    // The TTL passes, but node and git are still running: the wrappers stay, so the running
    // descendants keep their whole ancestry.
    const auto ttl = tree.configured_limits().tombstone_ttl;
    tree.expire(t0 + 1s + ttl);
    EXPECT_EQ(tree.stats().tombstones, 2u);
    EXPECT_EQ(tree.stats().kept_tombstones, 2u);
    EXPECT_EQ(pids(tree.ancestors_of(600)), (std::vector<std::uint32_t>{ 500, 400, 300, 200, 100, 4 }));
    tree.expire(t0 + 1s + 50 * ttl);
    EXPECT_EQ(pids(tree.ancestors_of(500)), (std::vector<std::uint32_t>{ 400, 300, 200, 100, 4 }));

    // Once the descendants exit, the chain drains in one pass: the wrappers' own retention
    // passed long ago, so each is released as soon as the level below it is gone.
    const auto end = t0 + 1s + 51 * ttl;
    tree.record_exit(600, 60, 70, end);
    tree.record_exit(500, 50, 71, end);
    EXPECT_EQ(tree.stats().tombstones, 4u);
    tree.expire(end + ttl - 1ms);
    EXPECT_EQ(tree.stats().tombstones, 4u) << "the descendants keep their own retention";
    tree.expire(end + ttl);
    EXPECT_EQ(tree.stats().tombstones, 0u);
    EXPECT_EQ(tree.stats().child_links, 2u) << "only the links of explorer and codex are left";
    EXPECT_FALSE(tree.contains(400, 40));
    EXPECT_FALSE(tree.contains(300, 30));
    EXPECT_TRUE(tree.contains(200, 20)) << "live processes are never expired";
}

TEST(ProcessTreeTest, ALiveDescendantKeepsItsAncestryAfterTheTtl)
{
    // The review's case: CODEX (alive) -> UPDATE (exited at once) -> NODE (alive), 11 minutes
    // later.
    process_tree tree;
    const auto t = process_tree::clock::time_point{};
    tree.record_start(proc(100, 1000, 1, L"CODEX.EXE"), t);
    tree.record_start(proc(200, 2000, 100, L"UPDATE.EXE"), t);
    tree.record_start(proc(300, 3000, 200, L"NODE.EXE"), t);
    tree.record_exit(200, 2000, 3500, t);
    ASSERT_EQ(pids(tree.ancestors_of(300)), (std::vector<std::uint32_t>{ 200, 100 }));

    tree.expire(t + 11min);
    const auto after = tree.ancestors_of(300);
    EXPECT_EQ(pids(after), (std::vector<std::uint32_t>{ 200, 100 }));
    EXPECT_EQ(after.stop, ancestry_stop::parent_unknown) << "PID 1 is not in the tree";
    EXPECT_TRUE(after.ancestors[0].exited);
}

TEST(ProcessTreeTest, AnExitedRootStillPassesItsLineageOn)
{
    // The matched application exits (a launcher); its running child keeps the link to it.
    process_tree tree;
    tree.record_start(proc(100, 10, 0, L"LAUNCHER.EXE"), t0);
    tree.record_start(proc(200, 20, 100, L"APP.EXE"), t0);
    tree.record_start(proc(300, 30, 200, L"HELPER.EXE"), t0);
    tree.record_exit(100, 10, 25, t0);
    tree.expire(t0 + 24h);
    EXPECT_EQ(pids(tree.ancestors_of(300)), (std::vector<std::uint32_t>{ 200, 100 }));
    EXPECT_TRUE(tree.contains(100, 10));

    // A tombstone with only an unrelated later holder of its parent ID is not kept for it.
    tree.record_start(proc(400, 40, 0, L"OTHER.EXE"), t0);
    tree.record_exit(400, 40, 45, t0);
    tree.record_start(proc(500, 50, 400, L"LATE.EXE"), t0); // created after 400 exited: not its child
    tree.expire(t0 + 24h + 1s);
    EXPECT_FALSE(tree.contains(400, 40));
}

TEST(ProcessTreeTest, LiveProcessesKeepTheirWholeAncestryUnderExpiryAndPidReuse)
{
    // Random starts and exits with reused PIDs, and an expiry after every step with a TTL of
    // 3 steps: every running process must still resolve the ancestry its history gives it.
    struct history_entry
    {
        std::uint32_t pid;
        std::uint64_t create;
        std::optional<std::uint64_t> exit;
        std::uint32_t parent;
    };
    std::mt19937 rng(4242);
    for (int round = 0; round < 40; ++round)
    {
        process_tree::limits limits;
        limits.tombstone_ttl = 3s;
        process_tree tree(limits);
        std::vector<history_entry> history;
        std::uint64_t clock = 1000;
        auto now = process_tree::clock::time_point{};
        const auto alive = [&](const std::uint32_t pid)
        {
            for (const auto& h : history)
                if (h.pid == pid && !h.exit)
                    return true;
            return false;
        };
        history.push_back({ 10, clock++, std::nullopt, 0 });
        tree.record_start(proc(10, history.back().create, 0, L"ROOT.EXE"), now);
        for (int step = 0; step < 300; ++step)
        {
            std::vector<std::size_t> live;
            for (std::size_t i = 0; i < history.size(); ++i)
                if (!history[i].exit)
                    live.push_back(i);
            if (rng() % 10 < 5 && !live.empty())
            {
                const auto parent = history[live[rng() % live.size()]].pid;
                const std::uint32_t pid = 20 + (rng() % 16) * 4;
                if (!alive(pid))
                {
                    history.push_back({ pid, clock++, std::nullopt, parent });
                    tree.record_start(proc(pid, history.back().create, parent, L"P.EXE"), now);
                }
            }
            else if (live.size() > 1)
            {
                auto& h = history[live[1 + rng() % (live.size() - 1)]];
                h.exit = clock++;
                tree.record_exit(h.pid, h.create, *h.exit, now);
            }
            now += 1s;
            tree.expire(now);

            for (const auto& h : history)
            {
                if (h.exit)
                    continue;
                std::vector<std::uint32_t> expected;
                const history_entry* current = &h;
                while (current->parent != 0)
                {
                    const history_entry* parent = nullptr;
                    for (const auto& c : history)
                        if (c.pid == current->parent && c.create <= current->create &&
                            (!c.exit || *c.exit >= current->create))
                            parent = &c;
                    if (parent == nullptr)
                        break;
                    expected.push_back(parent->pid);
                    current = parent;
                }
                ASSERT_EQ(pids(tree.ancestors_of(h.pid, h.create)), expected)
                    << "round " << round << " step " << step << " pid " << h.pid;
            }
        }
        // Once everything but the root has exited, the tree drains back to the root.
        for (auto& h : history)
            if (!h.exit && h.pid != 10)
            {
                h.exit = clock++;
                tree.record_exit(h.pid, h.create, *h.exit, now);
            }
        for (int i = 0; i < 64 && tree.size() > 1; ++i)
        {
            now += 3s;
            tree.expire(now);
        }
        EXPECT_EQ(tree.size(), 1u) << "round " << round;
    }
}

TEST(ProcessTreeTest, ATombstoneReferencedOnlyByAnExitedChildIsReleasedAfterIt)
{
    process_tree tree;
    tree.record_start(proc(100, 10, 0, L"A.EXE"), t0);
    tree.record_start(proc(200, 20, 100, L"B.EXE"), t0);
    tree.record_exit(100, 10, 30, t0);
    tree.record_exit(200, 20, 30, t0);
    const auto ttl = tree.configured_limits().tombstone_ttl;
    tree.expire(t0 + ttl);
    EXPECT_FALSE(tree.contains(200, 20));
    EXPECT_FALSE(tree.contains(100, 10)) << "released in the same pass: its own retention has passed";
    EXPECT_EQ(tree.size(), 0u);
}

TEST(ProcessTreeTest, AParentThatExitedRecentlyKeepsItsOwnRetention)
{
    process_tree tree;
    const auto ttl = tree.configured_limits().tombstone_ttl;
    tree.record_start(proc(100, 10, 0, L"A.EXE"), t0);
    tree.record_start(proc(200, 20, 100, L"B.EXE"), t0);
    tree.record_exit(200, 20, 30, t0);
    tree.record_exit(100, 10, 40, t0 + ttl - 1s); // the parent exited a second before the child's TTL ends

    tree.expire(t0 + ttl);
    EXPECT_FALSE(tree.contains(200, 20));
    EXPECT_TRUE(tree.contains(100, 10)) << "the cascade does not cut a recent exit short";
    tree.expire(t0 + 2 * ttl);
    EXPECT_FALSE(tree.contains(100, 10));
}

TEST(ProcessTreeTest, ErasingANodeRemovesItsParentLink)
{
    process_tree tree;
    tree.record_start(proc(100, 10, 0, L"ROOT.EXE"), t0);
    tree.record_start(proc(200, 20, 100, L"A.EXE"), t0);
    tree.record_start(proc(300, 30, 100, L"B.EXE"), t0);
    tree.record_start(proc(400, 40, 300, L"C.EXE"), t0);
    EXPECT_EQ(tree.stats().child_links, 3u) << "one link per node with a parent ID";

    tree.record_exit(400, 40, 45, t0);
    tree.record_exit(200, 20, 25, t0);
    tree.expire(t0 + tree.configured_limits().tombstone_ttl);
    EXPECT_EQ(tree.size(), 2u);
    EXPECT_EQ(tree.stats().child_links, 1u) << "only B's link to ROOT remains";

    // A node dropped by eviction, and one replaced by a generation with a creation time, lose
    // theirs too.
    process_tree::limits limits;
    limits.max_nodes = 3;
    process_tree tiny(limits);
    tiny.record_start(proc(100, 10, 4, L"A.EXE"), t0);
    tiny.record_start(proc(200, 20, 100, L"B.EXE"), t0);
    tiny.record_exit(100, 10, 15, t0);
    tiny.record_start(proc(300, 0, 200, L"C.EXE"), t0);
    EXPECT_EQ(tiny.stats().child_links, 3u);
    tiny.record_start(proc(400, 40, 200, L"D.EXE"), t0 + 1s); // evicts A's tombstone
    EXPECT_FALSE(tiny.contains(100, 10));
    EXPECT_EQ(tiny.stats().child_links, 3u) << "B, C and D; A's link is gone";
    tiny.record_start(proc(300, 30, 200, L"C.EXE"), t0 + 2s); // replaces C without a creation time
    EXPECT_FALSE(tiny.contains(300, 0));
    EXPECT_EQ(tiny.stats().child_links, 3u) << "the replaced generation's link is gone, the new one counted";
}

TEST(ProcessTreeTest, EvictionPrefersTombstonesNoDescendantNeeds)
{
    process_tree::limits limits;
    limits.max_nodes = 4;
    process_tree tree(limits);
    tree.record_start(proc(100, 10, 0, L"ROOT.EXE"), t0);
    tree.record_start(proc(200, 20, 100, L"LAUNCHER.EXE"), t0);
    tree.record_start(proc(300, 30, 200, L"APP.EXE"), t0);
    tree.record_start(proc(400, 40, 0, L"LONE.EXE"), t0);
    tree.record_exit(200, 20, 35, t0);        // oldest tombstone, referenced by APP
    tree.record_exit(400, 40, 45, t0 + 1s);   // unreferenced

    tree.record_start(proc(500, 50, 0, L"NEW.EXE"), t0 + 2s);
    EXPECT_TRUE(tree.contains(200, 20)) << "the referenced tombstone stays";
    EXPECT_FALSE(tree.contains(400, 40));
    EXPECT_EQ(tree.stats().evicted_tombstones, 1u);
    EXPECT_EQ(tree.stats().evicted_referenced_tombstones, 0u);

    // Only a referenced tombstone is left: the memory bound wins, and it is counted.
    tree.record_start(proc(600, 60, 0, L"NEWER.EXE"), t0 + 3s);
    EXPECT_FALSE(tree.contains(200, 20));
    EXPECT_EQ(tree.stats().evicted_tombstones, 2u);
    EXPECT_EQ(tree.stats().evicted_referenced_tombstones, 1u);
    EXPECT_EQ(tree.size(), 4u);
    EXPECT_EQ(tree.ancestors_of(300).stop, ancestry_stop::parent_unknown);
}

TEST(ProcessTreeTest, ProcessesMissingFromASnapshotAreMarkedExited)
{
    process_tree tree;
    tree.record_start(proc(100, 10, 0, L"A.EXE"), t0);
    tree.record_start(proc(200, 20, 100, L"B.EXE"), t0);
    tree.record_start(proc(300, 30, 100, L"C.EXE"), t0 + 5s); // recorded after the snapshot was taken

    // The snapshot (taken at t0 + 1s) lists 100 only: 200's exit was lost; 300 started later.
    const auto marked = tree.mark_absent_exited({ 100 }, t0 + 1s, t0 + 6s);
    EXPECT_EQ(marked, 1u);
    EXPECT_FALSE(tree.is_live(200, 20));
    EXPECT_TRUE(tree.contains(200, 20)) << "kept as a tombstone with an unknown exit time";
    EXPECT_TRUE(tree.is_live(300, 30));
    EXPECT_TRUE(tree.is_live(100, 10));
    EXPECT_EQ(tree.stats().absent_exits, 1u);
    EXPECT_EQ(tree.newest_state(200), process_tree::pid_state::exited);

    tree.expire(t0 + 6s + tree.configured_limits().tombstone_ttl);
    EXPECT_FALSE(tree.contains(200, 20));
}

TEST(ProcessTreeTest, AKnownCreationTimeReplacesGenerationsWithoutOne)
{
    process_tree tree;
    // The snapshot could not open 200 (creation time 0) ...
    tree.record_start(proc(200, 0, 100, L"B.EXE"), t0);
    tree.record_start(proc(300, 0, 0, L"C.EXE"), t0);
    tree.record_exit(300, 0, 0, t0);
    EXPECT_EQ(tree.size(), 2u);

    // ... and a later event or query reports it with its creation time.
    tree.record_start(proc(200, 20, 100, L"B.EXE"), t0 + 1s);
    tree.record_start(proc(300, 30, 0, L"C.EXE"), t0 + 1s);
    EXPECT_EQ(tree.size(), 2u);
    EXPECT_FALSE(tree.contains(200, 0));
    EXPECT_FALSE(tree.contains(300, 0));
    EXPECT_TRUE(tree.is_live(200, 20));
    EXPECT_EQ(tree.stats().unknown_time_removed, 2u);
    EXPECT_EQ(tree.stats().tombstones, 0u) << "the removed tombstone's entry is gone too";
    tree.expire(t0 + 24h);
    EXPECT_EQ(tree.size(), 2u);

    // A later snapshot that still cannot open it adds no second entry.
    tree.record_start(proc(200, 0, 100, L"B.EXE"), t0 + 2s);
    EXPECT_EQ(tree.size(), 2u);
    EXPECT_FALSE(tree.contains(200, 0));
}

TEST(ProcessTreeTest, NewestStateAndOwnerCreationTime)
{
    process_tree tree;
    EXPECT_EQ(tree.newest_state(100), process_tree::pid_state::unknown);
    tree.record_start(proc(100, 10, 0, L"A.EXE"), t0);
    EXPECT_EQ(tree.newest_state(100), process_tree::pid_state::live);
    EXPECT_EQ(tree.ancestors_of(100).owner_create_time, 10u);
    tree.record_exit(100, 10, 15, t0);
    EXPECT_EQ(tree.newest_state(100), process_tree::pid_state::exited);
    tree.record_start(proc(100, 20, 0, L"B.EXE"), t0);
    EXPECT_EQ(tree.newest_state(100), process_tree::pid_state::live);
    EXPECT_EQ(tree.ancestors_of(100).owner_create_time, 20u);
    EXPECT_EQ(tree.ancestors_of(100, 10).owner_create_time, 10u);
    EXPECT_EQ(tree.ancestors_of(999).owner_create_time, 0u);
}

TEST(ProcessTreeTest, AReusedParentIdIsNotAcceptedAsTheParent)
{
    process_tree tree;
    tree.record_start(proc(200, 20, 0, L"CODEX.EXE"), t0);
    tree.record_start(proc(500, 50, 300, L"NODE.EXE"), t0);
    // 300 (the real parent) is unknown; the ID now belongs to a process created after node.
    tree.record_start(proc(300, 70, 200, L"UNRELATED.EXE"), t0);

    const auto ancestry = tree.ancestors_of(500);
    EXPECT_TRUE(ancestry.ancestors.empty());
    EXPECT_EQ(ancestry.stop, ancestry_stop::pid_reuse);
}

TEST(ProcessTreeTest, AChildOfADeadAndReusedParentResolvesToTheOldGeneration)
{
    process_tree tree;
    tree.record_start(proc(200, 20, 0, L"CODEX.EXE"), t0);
    tree.record_start(proc(300, 30, 200, L"CMD.EXE"), t0);
    tree.record_start(proc(500, 50, 300, L"NODE.EXE"), t0);
    tree.record_exit(300, 30, 55, t0);
    // PID 300 is reused by an unrelated process started by someone else.
    tree.record_start(proc(300, 80, 900, L"OTHER.EXE"), t0);

    const auto ancestry = tree.ancestors_of(500);
    EXPECT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 300, 200 }));
    EXPECT_EQ(ancestry.ancestors[0].name, L"CMD.EXE");
    EXPECT_EQ(ancestry.ancestors[0].create_time, 30u);

    // The new holder of 300 resolves its own parent, not codex.
    EXPECT_EQ(tree.ancestors_of(300).missing_parent_pid, 900u);
}

TEST(ProcessTreeTest, AParentThatExitedBeforeTheChildWasCreatedIsRejected)
{
    process_tree tree;
    tree.record_start(proc(300, 30, 0, L"OLD.EXE"), t0);
    tree.record_exit(300, 30, 40, t0);
    // Created at 50 with parent 300, but that 300 exited at 40: the real parent is unknown.
    tree.record_start(proc(500, 50, 300, L"NODE.EXE"), t0);

    EXPECT_EQ(tree.ancestors_of(500).stop, ancestry_stop::pid_reuse);
}

TEST(ProcessTreeTest, EqualCreationTimesAreAccepted)
{
    process_tree tree;
    tree.record_start(proc(300, 50, 0, L"PARENT.EXE"), t0);
    tree.record_start(proc(500, 50, 300, L"CHILD.EXE"), t0);
    EXPECT_EQ(pids(tree.ancestors_of(500)), (std::vector<std::uint32_t>{ 300 }));
}

TEST(ProcessTreeTest, UnknownCreationTimesStopTheWalk)
{
    process_tree tree;
    // A seeded process that could not be opened has creation time 0.
    tree.record_start(proc(300, 0, 0, L"PROTECTED.EXE"), t0);
    tree.record_start(proc(500, 50, 300, L"CHILD.EXE"), t0);
    EXPECT_EQ(tree.ancestors_of(500).stop, ancestry_stop::unknown_time);

    tree.record_start(proc(600, 0, 500, L"UNKNOWN_TIME.EXE"), t0);
    EXPECT_EQ(tree.ancestors_of(600).stop, ancestry_stop::unknown_time);
}

TEST(ProcessTreeTest, TheOwnerIsItsNewestGeneration)
{
    process_tree tree;
    tree.record_start(proc(200, 20, 0, L"CODEX.EXE"), t0);
    tree.record_start(proc(100, 10, 0, L"LAUNCHER.EXE"), t0);
    tree.record_start(proc(500, 30, 200, L"NODE.EXE"), t0);
    tree.record_start(proc(500, 60, 100, L"OTHER.EXE"), t0); // the old 500 exited, ID reused

    EXPECT_EQ(pids(tree.ancestors_of(500)), (std::vector<std::uint32_t>{ 100 }));
    EXPECT_EQ(pids(tree.ancestors_of(500, 30)), (std::vector<std::uint32_t>{ 200 }));
    // The older generation was marked exited when its ID was reused.
    EXPECT_EQ(tree.stats().tombstones, 1u);
}

TEST(ProcessTreeTest, AnExitReportedBeforeTheSnapshotIsNotRevived)
{
    process_tree tree;
    // ETW reports the exit first; the seed snapshot taken a moment earlier still lists it.
    tree.record_exit(300, 30, 35, t0);
    tree.record_start(proc(300, 30, 200, L"CMD.EXE", L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE"), t0);
    tree.record_start(proc(500, 50, 300, L"NODE.EXE"), t0);
    tree.record_start(proc(200, 20, 0, L"CODEX.EXE"), t0);

    // exit_time 35 < node's 50, so 300 cannot be node's parent.
    EXPECT_EQ(tree.ancestors_of(500).stop, ancestry_stop::pid_reuse);
    const auto cmd = tree.ancestors_of(300, 30);
    EXPECT_EQ(pids(cmd), (std::vector<std::uint32_t>{ 200 }));
    EXPECT_EQ(tree.stats().tombstones, 1u);
}

TEST(ProcessTreeTest, RepeatedStartsFillOnlyMissingFields)
{
    process_tree tree;
    tree.record_start(proc(300, 30, 0, L"", L""), t0);
    tree.record_start(proc(300, 30, 200, L"CMD.EXE", L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE"), t0);
    tree.record_start(proc(300, 30, 999, L"OTHER.EXE", L"D:\\OTHER.EXE"), t0);
    tree.record_start(proc(200, 20, 0, L"CODEX.EXE"), t0);
    tree.record_start(proc(500, 50, 300, L"NODE.EXE"), t0);

    const auto ancestry = tree.ancestors_of(500);
    ASSERT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 300, 200 }));
    EXPECT_EQ(ancestry.ancestors[0].name, L"CMD.EXE");
    EXPECT_EQ(ancestry.ancestors[0].path, L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE");
    EXPECT_EQ(tree.size(), 3u);
}

TEST(ProcessTreeTest, AnExitWithoutCreationTimeMarksTheNewestLiveGeneration)
{
    process_tree tree;
    tree.record_start(proc(300, 30, 0, L"A.EXE"), t0);
    tree.record_exit(300, 0, 0, t0);
    EXPECT_EQ(tree.stats().tombstones, 1u);
    // No live generation left: nothing else changes, and an unknown PID is ignored.
    tree.record_exit(300, 0, 0, t0);
    tree.record_exit(301, 0, 0, t0);
    EXPECT_EQ(tree.stats().tombstones, 1u);
    EXPECT_EQ(tree.size(), 1u);
}

TEST(ProcessTreeTest, RootsCyclesAndTheDepthLimitStopTheWalk)
{
    process_tree::limits limits;
    limits.max_depth = 3;
    process_tree tree(limits);
    for (std::uint32_t pid = 8; pid <= 48; pid += 4)
        tree.record_start(proc(pid, pid, pid - 4, L"P.EXE"), t0);
    tree.record_start(proc(4, 1, 0, L"SYSTEM"), t0);

    const auto deep = tree.ancestors_of(48);
    EXPECT_EQ(pids(deep), (std::vector<std::uint32_t>{ 44, 40, 36 }));
    EXPECT_EQ(deep.stop, ancestry_stop::depth_limit);

    EXPECT_EQ(tree.ancestors_of(4).stop, ancestry_stop::root);
    EXPECT_EQ(pids(tree.ancestors_of(8)), (std::vector<std::uint32_t>{ 4 }));

    tree.record_start(proc(700, 70, 700, L"SELF.EXE"), t0);
    EXPECT_EQ(tree.ancestors_of(700).stop, ancestry_stop::cycle);
}

TEST(ProcessTreeTest, AFullTreeEvictsTheOldestTombstoneThenDropsNewProcesses)
{
    process_tree::limits limits;
    limits.max_nodes = 3;
    process_tree tree(limits);
    tree.record_start(proc(100, 10, 0, L"A.EXE"), t0);
    tree.record_start(proc(200, 20, 0, L"B.EXE"), t0);
    tree.record_start(proc(300, 30, 0, L"C.EXE"), t0);
    tree.record_exit(200, 20, 25, t0 + 1s);
    tree.record_exit(100, 10, 15, t0 + 2s);

    tree.record_start(proc(400, 40, 0, L"D.EXE"), t0 + 3s);
    EXPECT_EQ(tree.size(), 3u);
    EXPECT_FALSE(tree.contains(200, 20)); // oldest tombstone
    EXPECT_TRUE(tree.contains(100, 10));
    EXPECT_EQ(tree.stats().evicted_tombstones, 1u);

    tree.record_start(proc(500, 50, 0, L"E.EXE"), t0 + 3s);
    EXPECT_FALSE(tree.contains(100, 10));
    EXPECT_EQ(tree.stats().evicted_tombstones, 2u);

    // Only live processes are left: a new one is dropped, nothing live is removed.
    tree.record_start(proc(600, 60, 0, L"F.EXE"), t0 + 3s);
    EXPECT_FALSE(tree.contains(600, 60));
    EXPECT_EQ(tree.stats().dropped_starts, 1u);
    EXPECT_EQ(tree.size(), 3u);
    EXPECT_TRUE(tree.contains(300, 30) && tree.contains(400, 40) && tree.contains(500, 50));

    // An exit of an unknown process with a full tree is dropped too.
    tree.record_exit(700, 70, 75, t0 + 3s);
    EXPECT_FALSE(tree.contains(700, 70));
}

TEST(ProcessTreeTest, ExpiredTombstonesFreeTheirSlotsAndClearResets)
{
    process_tree tree;
    add_codex_chain(tree);
    tree.record_exit(500, 50, 60, t0);
    EXPECT_EQ(tree.size(), 6u);
    tree.expire(t0 + tree.configured_limits().tombstone_ttl);
    EXPECT_EQ(tree.size(), 5u);
    EXPECT_FALSE(tree.newest_create_time(500).has_value());
    EXPECT_EQ(tree.newest_create_time(400).value_or(0), 40u);

    tree.clear();
    EXPECT_EQ(tree.size(), 0u);
    EXPECT_EQ(tree.stats().tombstones, 0u);
    EXPECT_EQ(tree.ancestors_of(400).stop, ancestry_stop::owner_unknown);
}

TEST(ProcessTreeTest, NtImagePathsAreConvertedToWin32Paths)
{
    const std::vector<device_drive_mapping> devices{
        { L"\\DEVICE\\HARDDISKVOLUME3", L"C:" },
        { L"\\DEVICE\\HARDDISKVOLUME30", L"E:" },
        { L"\\DEVICE\\HARDDISKVOLUME4", L"D:" },
    };

    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\HARDDISKVOLUME3\\WINDOWS\\SYSTEM32\\CMD.EXE", devices),
        L"C:\\WINDOWS\\SYSTEM32\\CMD.EXE");
    // The longest device that ends at a separator wins.
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\HARDDISKVOLUME30\\APP\\A.EXE", devices), L"E:\\APP\\A.EXE");
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\HARDDISKVOLUME4\\A.EXE", devices), L"D:\\A.EXE");
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\HARDDISKVOLUME5\\A.EXE", devices), L"");
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\HARDDISKVOLUME3", devices), L"");
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\MUP\\SERVER\\SHARE\\A.EXE", devices), L"\\\\SERVER\\SHARE\\A.EXE");
    // Mapped network drives: the redirector components are dropped and the UNC form is used.
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\MUP\\;LANMANREDIRECTOR\\;Z:000000000001A2B3\\SERVER\\SHARE\\A.EXE", devices),
        L"\\\\SERVER\\SHARE\\A.EXE");
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\LANMANREDIRECTOR\\;Z:000000000001A2B3\\SERVER\\SHARE\\A.EXE", devices),
        L"\\\\SERVER\\SHARE\\A.EXE");
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\LANMANREDIRECTOR\\SERVER\\SHARE\\A.EXE", devices), L"\\\\SERVER\\SHARE\\A.EXE");
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\MUP\\;LANMANREDIRECTOR", devices), L"");
    EXPECT_EQ(nt_path_to_win32(L"\\DEVICE\\MUP\\;LANMANREDIRECTOR\\", devices), L"");
    EXPECT_EQ(nt_path_to_win32(L"\\??\\C:\\TOOLS\\A.EXE", devices), L"C:\\TOOLS\\A.EXE");
    EXPECT_EQ(nt_path_to_win32(L"\\??\\UNC\\SERVER\\SHARE\\A.EXE", devices), L"\\\\SERVER\\SHARE\\A.EXE");
    EXPECT_EQ(nt_path_to_win32(L"\\??\\GLOBALROOT\\X", devices), L"");
    EXPECT_EQ(nt_path_to_win32(L"C:\\ALREADY\\WIN32.EXE", devices), L"C:\\ALREADY\\WIN32.EXE");
    EXPECT_EQ(nt_path_to_win32(L"\\\\SERVER\\SHARE\\A.EXE", devices), L"\\\\SERVER\\SHARE\\A.EXE");
    EXPECT_EQ(nt_path_to_win32(L"", devices), L"");
    EXPECT_EQ(nt_path_to_win32(L"SYSTEM", devices), L"");
}

TEST(ProcessTreeTest, FileNameOfAPath)
{
    EXPECT_EQ(iphelper::file_name_of(L"C:\\A\\B.EXE"), L"B.EXE");
    EXPECT_EQ(iphelper::file_name_of(L"\\DEVICE\\X\\NODE.EXE"), L"NODE.EXE");
    EXPECT_EQ(iphelper::file_name_of(L"B.EXE"), L"B.EXE");
    EXPECT_EQ(iphelper::file_name_of(L"C:\\A\\"), L"");
}

// -------------------------------------------------------------------------------------------------
// Resolving the owner of a socket row (process_tree_tracker::resolve_owner)
// -------------------------------------------------------------------------------------------------

namespace
{
    using iphelper::owner_resolution;
    using iphelper::resolve_owner_generation;
    using state_t = iphelper::process_tree::pid_state;
    constexpr std::uint32_t denied = iphelper::owner_error_access_denied;
    constexpr std::uint32_t invalid = iphelper::owner_error_invalid_parameter;
    constexpr std::uint32_t other_error = 1455; // ERROR_COMMITMENT_LIMIT, any other failure
}

TEST(OwnerResolutionTest, ANewestGenerationThatExitedRecentlyIsReportedWithItsCreationTime)
{
    process_tree tree;
    tree.record_start(proc(300, 30, 200, L"HELPER.EXE"), t0);
    EXPECT_FALSE(tree.recently_exited_create_time(300, t0, 60s)) << "still live";
    tree.record_exit(300, 30, 35, t0 + 10s);
    ASSERT_TRUE(tree.recently_exited_create_time(300, t0 + 20s, 60s));
    EXPECT_EQ(*tree.recently_exited_create_time(300, t0 + 20s, 60s), 30u);
    EXPECT_FALSE(tree.recently_exited_create_time(300, t0 + 71s, 60s)) << "the exit is too old to say who owned a row";
    EXPECT_FALSE(tree.recently_exited_create_time(999, t0, 60s)) << "unknown ID";
}

TEST(OwnerResolutionTest, OnlyTheNewestGenerationCountsWhenAnIdIsReused)
{
    process_tree tree;
    tree.record_start(proc(300, 30, 200, L"OLD.EXE"), t0);
    tree.record_exit(300, 30, 35, t0 + 1s);
    tree.record_start(proc(300, 60, 200, L"NEW.EXE"), t0 + 2s);
    EXPECT_FALSE(tree.recently_exited_create_time(300, t0 + 3s, 60s))
        << "the newest generation is live: the older exit is not the owner";
    tree.record_exit(300, 60, 65, t0 + 4s);
    EXPECT_EQ(*tree.recently_exited_create_time(300, t0 + 5s, 60s), 60u);
}

TEST(OwnerResolutionTest, NoProcessHoldingTheIdKeepsAnExitedOwnerAndALiveOneWhoseExitIsInFlight)
{
    EXPECT_EQ(resolve_owner_generation(state_t::exited, true, invalid, false), owner_resolution::use_tree);
    EXPECT_EQ(resolve_owner_generation(state_t::live, false, invalid, false), owner_resolution::use_tree);
    // An exit long ago: the row cannot be that process's, and nobody holds the ID to query.
    EXPECT_EQ(resolve_owner_generation(state_t::exited, false, invalid, false), owner_resolution::query_new);
}

TEST(OwnerResolutionTest, AnotherHolderOfTheIdIsQueriedNotTheOldProcess)
{
    for (const auto state : { state_t::live, state_t::exited })
    {
        EXPECT_EQ(resolve_owner_generation(state, true, 0, false), owner_resolution::query_new);
        EXPECT_EQ(resolve_owner_generation(state, true, 0, true), owner_resolution::use_tree);
    }
    EXPECT_EQ(resolve_owner_generation(state_t::unknown, false, 0, false), owner_resolution::query_new);
}

TEST(OwnerResolutionTest, AFailedConfirmationOfALiveGenerationIsUnknownExceptForAProtectedProcess)
{
    // The lost-exit scenario: the ID was reused and the new holder cannot be confirmed.
    EXPECT_EQ(resolve_owner_generation(state_t::live, false, other_error, false), owner_resolution::unknown);
    // A protected process cannot be opened for its times; the tree's live node stays the answer.
    EXPECT_EQ(resolve_owner_generation(state_t::live, false, denied, false), owner_resolution::use_tree);
}

TEST(OwnerResolutionTest, AnExitedGenerationIsNeverKeptWhenAnotherProcessHoldsTheId)
{
    EXPECT_EQ(resolve_owner_generation(state_t::exited, true, denied, false), owner_resolution::query_new);
    EXPECT_EQ(resolve_owner_generation(state_t::exited, true, other_error, false), owner_resolution::query_new);
}

TEST(ImagePathQueryTest, ABufferThatIsTooSmallIsGrownUntilThePathFits)
{
    const std::wstring path = L"C:\\" + std::wstring(5000, L'D') + L"\\X.EXE";
    int calls = 0;
    const auto result = iphelper::read_growing_string([&](wchar_t* buffer, std::uint32_t& length) -> std::uint32_t
        {
            ++calls;
            if (path.size() + 1 > length)
                return iphelper::owner_error_insufficient_buffer;
            std::copy(path.begin(), path.end(), buffer);
            length = static_cast<std::uint32_t>(path.size());
            return 0;
        });
    EXPECT_EQ(result, path);
    EXPECT_EQ(calls, 4) << "1024, 2048, 4096, then 8192 characters";
}

TEST(ImagePathQueryTest, AnotherErrorStopsAtOnceAndAPathBeyondTheLimitIsRefused)
{
    int calls = 0;
    EXPECT_TRUE(iphelper::read_growing_string([&](wchar_t*, std::uint32_t&) -> std::uint32_t
        {
            ++calls;
            return 5; // access denied
        }).empty());
    EXPECT_EQ(calls, 1);

    std::size_t largest = 0;
    EXPECT_TRUE(iphelper::read_growing_string([&](wchar_t*, std::uint32_t& length) -> std::uint32_t
        {
            largest = length;
            return iphelper::owner_error_insufficient_buffer;
        }).empty());
    EXPECT_EQ(largest, iphelper::image_path_max_size);
}

TEST(ProcessTreeTest, EvictionNeverRemovesTheParentOfTheProcessBeingRecorded)
{
    process_tree::limits limits;
    limits.max_nodes = 4;
    process_tree tree(limits);
    tree.record_start(proc(100, 10, 0, L"CODEX.EXE"), t0);
    tree.record_start(proc(200, 20, 0, L"OTHER.EXE"), t0);
    tree.record_start(proc(300, 30, 0, L"LIVE.EXE"), t0);
    tree.record_start(proc(400, 40, 0, L"LIVE2.EXE"), t0);
    tree.record_exit(100, 10, 50, t0);       // the oldest tombstone, referenced by nothing yet
    tree.record_exit(200, 20, 50, t0 + 1s);  // a newer one, also unreferenced

    // A child of codex, created before codex exited, is recorded into a full tree (its start was
    // late, or it came from a snapshot): codex's tombstone would be the first victim.
    tree.record_start(proc(500, 45, 100, L"NODE.EXE"), t0 + 2s);
    EXPECT_TRUE(tree.contains(100, 10)) << "the new process's parent is kept";
    EXPECT_FALSE(tree.contains(200, 20)) << "another tombstone makes room";
    EXPECT_EQ(tree.stats().evicted_referenced_tombstones, 0u);
    EXPECT_EQ(pids(tree.ancestors_of(500)), (std::vector<std::uint32_t>{ 100 }));

    // Only the parent's tombstone is left besides live processes: the start is dropped rather
    // than recorded without its ancestry.
    process_tree single(limits);
    single.record_start(proc(100, 10, 0, L"CODEX.EXE"), t0);
    single.record_start(proc(300, 30, 0, L"LIVE.EXE"), t0);
    single.record_start(proc(400, 40, 0, L"LIVE2.EXE"), t0);
    single.record_start(proc(600, 60, 0, L"LIVE3.EXE"), t0);
    single.record_exit(100, 10, 50, t0);
    single.record_start(proc(500, 45, 100, L"NODE.EXE"), t0 + 1s);
    EXPECT_TRUE(single.contains(100, 10));
    EXPECT_FALSE(single.contains(500, 45));
    EXPECT_EQ(single.stats().dropped_starts, 1u);

    // A process without a parent there still evicts the oldest tombstone, as before.
    single.record_start(proc(700, 70, 0, L"LONE.EXE"), t0 + 2s);
    EXPECT_FALSE(single.contains(100, 10));
    EXPECT_TRUE(single.contains(700, 70));
}

TEST(ProcessTreeTest, AReusedParentReportsItsIdSoTheCallerCanQueryTheHolder)
{
    process_tree tree;
    tree.record_start(proc(300, 30, 0, L"OLD.EXE"), t0);
    tree.record_exit(300, 30, 40, t0);
    tree.record_start(proc(500, 50, 300, L"NODE.EXE"), t0); // its real parent 300 (created 45) is not known yet

    auto ancestry = tree.ancestors_of(500);
    ASSERT_EQ(ancestry.stop, ancestry_stop::pid_reuse);
    EXPECT_EQ(ancestry.missing_parent_pid, 300u);
    EXPECT_EQ(ancestry.missing_parent_child_create_time, 50u);

    // The tracker queries the holder of 300 and records it: the walk then succeeds.
    tree.record_start(proc(300, 45, 0, L"LAUNCHER.EXE"), t0);
    ancestry = tree.ancestors_of(500);
    EXPECT_EQ(ancestry.stop, ancestry_stop::root);
    ASSERT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 300 }));
    EXPECT_EQ(ancestry.ancestors[0].create_time, 45u);
}

TEST(ProcessTreeTest, AncestorsCarryTheirExitTimeAndWhetherTheyAreTheNewestGeneration)
{
    process_tree tree;
    tree.record_start(proc(100, 10, 0, L"ROOT.EXE"), t0);
    tree.record_start(proc(200, 20, 100, L"CODEX.EXE"), t0);
    tree.record_start(proc(300, 30, 200, L"NODE.EXE"), t0);
    tree.record_exit(200, 20, 35, t0);
    tree.record_start(proc(200, 90, 0, L"LATER.EXE"), t0); // the ID is reused after node started
    // ROOT's exit is learned without a time (a snapshot no longer lists it).
    tree.mark_absent_exited({ 200, 300 }, t0 + 1s, t0 + 1s);

    const auto ancestry = tree.ancestors_of(300);
    ASSERT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 200, 100 }));
    EXPECT_TRUE(ancestry.ancestors[0].exited);
    EXPECT_EQ(ancestry.ancestors[0].exit_time, 35u);
    EXPECT_FALSE(ancestry.ancestors[0].newest) << "a newer generation of 200 exists";
    EXPECT_TRUE(ancestry.ancestors[1].exited);
    EXPECT_EQ(ancestry.ancestors[1].exit_time, 0u);
    EXPECT_TRUE(ancestry.ancestors[1].newest);

    EXPECT_FALSE(iphelper::ancestor_needs_confirmation(ancestry.ancestors[0])) << "bounded by a newer generation";
    EXPECT_TRUE(iphelper::ancestor_needs_confirmation(ancestry.ancestors[1])) << "exited at an unknown time";

    iphelper::process_ancestor live{ 1, 10, L"A.EXE", {}, false, 0, true };
    EXPECT_TRUE(iphelper::ancestor_needs_confirmation(live)) << "its exit may be in flight";
    live.newest = false;
    EXPECT_FALSE(iphelper::ancestor_needs_confirmation(live));
    iphelper::process_ancestor known_exit{ 1, 10, L"A.EXE", {}, true, 50, true };
    EXPECT_FALSE(iphelper::ancestor_needs_confirmation(known_exit)) << "the walk already checked the exit time";
}

TEST(ProcessTreeTest, ConfirmingAnAncestorFindsAHolderThatStartedBetweenItAndTheChild)
{
    using iphelper::ancestor_confirmation;
    using iphelper::confirm_ancestor;
    constexpr std::uint32_t ok = 0;

    // Codex (created 10) exited, its stop event in flight; a launcher (created 40) took its ID
    // and started the child (created 50).
    EXPECT_EQ(confirm_ancestor(10, 50, ok, 40), ancestor_confirmation::replaced);
    EXPECT_EQ(confirm_ancestor(10, 50, ok, 50), ancestor_confirmation::replaced) << "equal times are accepted as parent";
    // The same process holds the ID: confirmed.
    EXPECT_EQ(confirm_ancestor(10, 50, ok, 10), ancestor_confirmation::keep);
    // A holder created after the child: the ID was reused later, the ancestor stands.
    EXPECT_EQ(confirm_ancestor(10, 50, ok, 60), ancestor_confirmation::keep);
    // No holder, a protected one, or any failure: nothing better than the tree.
    EXPECT_EQ(confirm_ancestor(10, 50, iphelper::owner_error_invalid_parameter, 0), ancestor_confirmation::keep);
    EXPECT_EQ(confirm_ancestor(10, 50, iphelper::owner_error_access_denied, 0), ancestor_confirmation::keep);
    EXPECT_EQ(confirm_ancestor(10, 50, ok, 0), ancestor_confirmation::keep);
}

TEST(ProcessTreeTest, TheGenerationAtATimeFollowsTheParentRule)
{
    process_tree tree;
    tree.record_start(proc(300, 100, 0, L"OLD.EXE"), t0);
    tree.record_exit(300, 100, 200, t0);
    tree.record_start(proc(300, 300, 0, L"NEW.EXE"), t0);

    EXPECT_EQ(tree.generation_at(300, 150), std::optional<std::uint64_t>(100));
    EXPECT_FALSE(tree.generation_at(300, 250)) << "the old one had exited, the new one did not exist yet";
    EXPECT_EQ(tree.generation_at(300, 400), std::optional<std::uint64_t>(300));
    EXPECT_FALSE(tree.generation_at(300, 50));
    EXPECT_FALSE(tree.generation_at(300, 0));
    EXPECT_FALSE(tree.generation_at(999, 150));
}

TEST(ProcessTreeTest, AHolderCreatedAfterTheSocketRowDoesNotOwnIt)
{
    using iphelper::filetime_ticks_per_second;
    using iphelper::holder_postdates_row;
    constexpr std::uint64_t now = 134'000'000'000'000'000ull; // 2025
    constexpr std::int64_t row = static_cast<std::int64_t>(now - 10 * filetime_ticks_per_second);

    EXPECT_TRUE(holder_postdates_row(now - 5 * filetime_ticks_per_second, row, now)) << "created after the row";
    EXPECT_FALSE(holder_postdates_row(now - 20 * filetime_ticks_per_second, row, now)) << "the row's real owner";
    EXPECT_FALSE(holder_postdates_row(static_cast<std::uint64_t>(row), row, now)) << "same instant";

    // A timestamp that is not a usable FILETIME never rejects an owner.
    EXPECT_FALSE(holder_postdates_row(now, 0, now));
    EXPECT_FALSE(holder_postdates_row(now, -1, now));
    EXPECT_FALSE(holder_postdates_row(now, 123456789, now)) << "before 2000: not a FILETIME";
    EXPECT_FALSE(holder_postdates_row(now, static_cast<std::int64_t>(now + 3600 * filetime_ticks_per_second), now))
        << "in the future";
    EXPECT_FALSE(holder_postdates_row(0, row, now)) << "unknown holder";
}

TEST(ProcessTreeTest, AnExitSeenBeforeItsStartDoesNotEndTheWalkAsARoot)
{
    process_tree tree;
    tree.record_start(proc(200, 20, 100, L"CODEX.EXE"), t0);
    // cmd's ProcessStop is delivered before its ProcessStart; git (its child) starts meanwhile.
    tree.record_exit(300, 30, 60, t0);
    tree.record_start(proc(400, 40, 300, L"GIT.EXE"), t0);

    auto ancestry = tree.ancestors_of(400);
    EXPECT_EQ(ancestry.stop, ancestry_stop::start_unknown) << "cmd's start was not seen: not a root";
    EXPECT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 300 }));

    // The late start fills the stand-in in, and the walk reaches codex.
    tree.record_start(proc(300, 30, 200, L"CMD.EXE"), t0);
    ancestry = tree.ancestors_of(400);
    EXPECT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 300, 200 }));
    EXPECT_EQ(ancestry.ancestors[0].name, L"CMD.EXE");

    // The owner itself can be such a stand-in too.
    tree.record_exit(500, 50, 70, t0);
    EXPECT_EQ(tree.ancestors_of(500, 50).stop, ancestry_stop::start_unknown);
}

TEST(ProcessTreeTest, AProcessWhoseParentCouldNotBeReadIsNotTakenAsARoot)
{
    process_tree tree;
    tree.record_start(proc(200, 20, 100, L"CODEX.EXE"), t0);

    // A synchronous query found cmd but could not read its parent: not "no parent".
    auto unreadable = proc(300, 30, 0, L"CMD.EXE");
    unreadable.parent_unreadable = true;
    tree.record_start(unreadable, t0);
    tree.record_start(proc(400, 40, 300, L"GIT.EXE"), t0);

    auto ancestry = tree.ancestors_of(400);
    EXPECT_EQ(ancestry.stop, ancestry_stop::start_unknown) << "cmd's parent is unknown: the walk must not end as a root";
    EXPECT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 300 }));

    // The owner itself is not a root either.
    EXPECT_EQ(tree.ancestors_of(300, 30).stop, ancestry_stop::start_unknown);

    // Repeating the unreadable record changes nothing; the process's own start fills it in.
    tree.record_start(unreadable, t0);
    EXPECT_EQ(tree.ancestors_of(400).stop, ancestry_stop::start_unknown);
    tree.record_start(proc(300, 30, 200, L"CMD.EXE"), t0);
    ancestry = tree.ancestors_of(400);
    EXPECT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 300, 200 }));
    EXPECT_NE(ancestry.stop, ancestry_stop::start_unknown);

    // An unreadable record never downgrades a process whose start was seen.
    tree.record_start(unreadable, t0);
    EXPECT_EQ(pids(tree.ancestors_of(400)), (std::vector<std::uint32_t>{ 300, 200 }));
}

TEST(ProcessTreeTest, AStartUnknownAnswerOnARunningProcessIsNeverMemoized)
{
    using iphelper::ancestry_is_memoizable;
    process_tree tree;
    tree.record_start(proc(200, 20, 100, L"CODEX.EXE"), t0);
    // A synchronous query found cmd (started long ago) but could not read its parent.
    auto unreadable = proc(300, 30, 0, L"CMD.EXE");
    unreadable.parent_unreadable = true;
    tree.record_start(unreadable, t0);
    tree.record_start(proc(400, 40, 300, L"GIT.EXE"), t0);

    // The walk from git stops on running cmd; from cmd itself it stops on the owner.
    const auto from_git = tree.ancestors_of(400);
    ASSERT_EQ(from_git.stop, ancestry_stop::start_unknown);
    EXPECT_TRUE(from_git.stop_node_live);
    EXPECT_FALSE(ancestry_is_memoizable(from_git, true)) << "even for an owner older than the settle time";
    const auto from_cmd = tree.ancestors_of(300, 30);
    ASSERT_EQ(from_cmd.stop, ancestry_stop::start_unknown);
    EXPECT_TRUE(from_cmd.stop_node_live);
    EXPECT_FALSE(ancestry_is_memoizable(from_cmd, true));

    // A late parent is seen by the next walk: it is not stuck behind a remembered answer.
    tree.record_start(proc(300, 30, 200, L"CMD.EXE"), t0);
    const auto filled = tree.ancestors_of(400);
    EXPECT_EQ(pids(filled), (std::vector<std::uint32_t>{ 300, 200 }));
    EXPECT_EQ(filled.stop, ancestry_stop::parent_unknown) << "codex's own parent (100) is not in this tree";
    EXPECT_TRUE(ancestry_is_memoizable(filled, true));

    // The stand-in of a process whose exit was seen first is final once the owner has settled.
    tree.record_exit(500, 50, 70, t0);
    tree.record_start(proc(600, 60, 500, L"X.EXE"), t0);
    const auto exited = tree.ancestors_of(600);
    ASSERT_EQ(exited.stop, ancestry_stop::start_unknown);
    EXPECT_FALSE(exited.stop_node_live);
    EXPECT_TRUE(ancestry_is_memoizable(exited, true));
    EXPECT_FALSE(ancestry_is_memoizable(exited, false)) << "a young owner: its parent's start may be in flight";
}

TEST(ProcessTreeHelperTest, WhichAncestryAnswersAreMemoized)
{
    using iphelper::ancestry_is_memoizable;
    iphelper::process_ancestry answer;
    answer.stop = ancestry_stop::owner_unknown;
    EXPECT_FALSE(ancestry_is_memoizable(answer, true));
    for (const auto stop : { ancestry_stop::parent_unknown, ancestry_stop::pid_reuse })
    {
        answer.stop = stop;
        EXPECT_FALSE(ancestry_is_memoizable(answer, false));
        EXPECT_TRUE(ancestry_is_memoizable(answer, true));
    }
    for (const auto stop : { ancestry_stop::root, ancestry_stop::unknown_time, ancestry_stop::depth_limit,
             ancestry_stop::cycle })
    {
        answer.stop = stop;
        EXPECT_TRUE(ancestry_is_memoizable(answer, false));
        EXPECT_TRUE(ancestry_is_memoizable(answer, true));
    }
}

TEST(ProcessTreeTest, ALateStartOfAnOlderGenerationIsRecordedAsExited)
{
    process_tree::limits limits;
    limits.tombstone_ttl = 1min;
    process_tree tree(limits);
    tree.record_start(proc(300, 80, 0, L"NEW.EXE"), t0);
    // The start of an older holder of the ID arrives late: it must have exited before 80.
    tree.record_start(proc(300, 30, 0, L"OLD.EXE"), t0);

    EXPECT_FALSE(tree.is_live(300, 30));
    EXPECT_TRUE(tree.is_live(300, 80));
    EXPECT_EQ(tree.newest_state(300), process_tree::pid_state::live);
    tree.expire(t0 + 2min);
    EXPECT_FALSE(tree.contains(300, 30)) << "released like any other tombstone";
    EXPECT_TRUE(tree.contains(300, 80));
}

TEST(ProcessTreeHelperTest, SnapshotEntryConsistencyComparesTheCreationTimeWithTheSnapshotTime)
{
    using iphelper::snapshot_entry_is_consistent;
    // The entry's parent and name come from the snapshot, its creation time from opening the ID
    // afterwards: a process created after the snapshot is another holder of the ID.
    EXPECT_TRUE(snapshot_entry_is_consistent(100, 200));
    EXPECT_TRUE(snapshot_entry_is_consistent(200, 200));
    EXPECT_FALSE(snapshot_entry_is_consistent(201, 200));
    EXPECT_TRUE(snapshot_entry_is_consistent(0, 200)) << "could not be opened: kept without a creation time";
    EXPECT_TRUE(snapshot_entry_is_consistent(300, 0)) << "the snapshot time is unknown";
}

TEST(ProcessTreeHelperTest, NegativeCachePolicyExcludesOnlyNoSuchProcess)
{
    using iphelper::negative_cache_query_failure;
    EXPECT_FALSE(negative_cache_query_failure(iphelper::owner_error_invalid_parameter))
        << "no such process: a new holder of the ID may connect at once";
    EXPECT_TRUE(negative_cache_query_failure(iphelper::owner_error_access_denied));
    EXPECT_TRUE(negative_cache_query_failure(0)) << "opened, but no usable path or time";
    EXPECT_TRUE(negative_cache_query_failure(31));
}

TEST(ProcessTreeTest, TheDefaultDepthLimitIs256Ancestors)
{
    EXPECT_EQ(process_tree::limits{}.max_depth, 256u);
    process_tree tree;
    // A chain of 300 processes, PIDs 100 .. 399, each started by the previous one; codex is a root.
    tree.record_start(proc(100, 100, 0, L"CODEX.EXE"), t0);
    for (std::uint32_t pid = 101; pid < 400; ++pid)
        tree.record_start(proc(pid, pid, pid - 1, L"P.EXE"), t0);

    // A descendant 256 process levels below codex still reaches it (and the walk sees the root).
    auto at_limit = tree.ancestors_of(100 + 256);
    EXPECT_EQ(at_limit.ancestors.size(), 256u);
    EXPECT_EQ(at_limit.stop, ancestry_stop::root);
    EXPECT_EQ(at_limit.ancestors.back().pid, 100u);

    // One level further, the walk stops at the limit before codex.
    auto beyond = tree.ancestors_of(100 + 257);
    EXPECT_EQ(beyond.ancestors.size(), 256u);
    EXPECT_EQ(beyond.stop, ancestry_stop::depth_limit);
    EXPECT_EQ(beyond.ancestors.back().pid, 101u);
}

TEST(ProcessTreeTest, ARestartLosesAncestryThroughProcessesThatHadExited)
{
    // Known limitation (documented): the tracker starts with an empty tree and seeds it from the
    // processes that are running, so a chain through an exited process is lost across a restart.
    process_tree before;
    before.record_start(proc(100, 100, 4, L"CODEX.EXE"), t0);
    before.record_start(proc(101, 101, 100, L"CMD.EXE"), t0);
    before.record_start(proc(102, 102, 101, L"NODE.EXE"), t0);
    before.record_exit(101, 101, 0, t0); // the shell exits; node keeps running
    EXPECT_EQ(pids(before.ancestors_of(102)), (std::vector<std::uint32_t>{ 101, 100 }));

    process_tree after_restart; // the snapshot lists codex and node, not the exited cmd
    after_restart.record_start(proc(100, 100, 4, L"CODEX.EXE"), t0);
    after_restart.record_start(proc(102, 102, 101, L"NODE.EXE"), t0);
    const auto lost = after_restart.ancestors_of(102);
    EXPECT_TRUE(lost.ancestors.empty());
    EXPECT_EQ(lost.stop, ancestry_stop::parent_unknown);
    EXPECT_EQ(lost.missing_parent_pid, 101u);
}
