// Process tree for child-process inheritance (process_tree.h).
//
// The tree is keyed by (PID, creation time) so that PID reuse cannot attach a child to an
// unrelated process, keeps exited processes as tombstones for a bounded time so late children
// still resolve their ancestry, and is bounded in size. These tests drive it with scripted
// starts and exits; process_tree_tracker.h feeds the same calls from ETW, a snapshot, and
// synchronous queries on Windows.
//
// The header has no Windows dependencies, so this file also builds outside the Windows test
// project (see netlib/test/portable/run-portable-tests.sh).

#include "pch.h"
#include "../../src/iphelper/process_tree.h"

#include <chrono>
#include <cstdint>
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

    // Once the tombstones expire, the chain is broken at the dead wrapper (fail-direct).
    tree.expire(t0 + 1s + tree.configured_limits().tombstone_ttl - 1ms);
    EXPECT_EQ(tree.stats().tombstones, 2u);
    tree.expire(t0 + 1s + tree.configured_limits().tombstone_ttl);
    EXPECT_EQ(tree.stats().tombstones, 0u);
    ancestry = tree.ancestors_of(600);
    EXPECT_EQ(pids(ancestry), (std::vector<std::uint32_t>{ 500 }));
    EXPECT_EQ(ancestry.stop, ancestry_stop::parent_unknown);
    EXPECT_EQ(ancestry.missing_parent_pid, 400u);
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
