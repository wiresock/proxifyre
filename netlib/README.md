# netlib

Utility C++ classes used for the network development.

## Native tests

`netlib-tests` (`netlib-tests/netlib-tests.vcxproj`) is a native x64 GoogleTest executable for
netlib code. It is test-only: no product project references it, it is not part of the release
payload, and it has only x64 configurations (the solution's x86 and ARM64 configurations do not
build it). Test sources live under `netlib/test/`. It also hosts
`netlib-tests/launcher_security_policy_test.cpp`, which covers the ProxiFyreUI launcher's
owner and DACL policy (`ProxiFyreUILauncher/SecurityPolicy.h`).

Prerequisites: Visual Studio 2022 (v143 toolset) and `ms-gsl:x64-windows` from vcpkg with
`vcpkg integrate install`, as for the product build.

From a VS 2022 developer PowerShell at the repository root (the same commands run in
`.github/workflows/native-tests.yml`):

```powershell
msbuild netlib-tests\netlib-tests.vcxproj -t:Restore -p:RestorePackagesConfig=true "-p:SolutionDir=$PWD\" -p:Platform=x64
msbuild socksify.sln -t:netlib-tests -m -p:Configuration=Debug -p:Platform=x64
.\bin\tests\x64\Debug\netlib-tests.exe
```

`nuget restore socksify.sln` also restores the GoogleTest package when the NuGet CLI is
available. Use `Release` in place of `Debug` for the optimized build.

The run ends with `netlib-tests summary: N run: V verified, U unsupported, F failed.`

Exit codes: `0` success; `1` at least one failed test; `4` no test matched the filter; `5` one or
more cases could not be exercised on this host and nothing failed. Unsupported cases print
`[ UNSUPPORTED ]` with the reason, are recorded as an `unsupported` property in the XML output,
and are not counted as verified; pass `--netlib_allow_unsupported` to accept them explicitly (CI
does so and reports each one as a warning). UNSUPPORTED is used only for documented conditions:
successful OS table captures showing a dual-stack path cannot be isolated, or a recognized socket
limitation (`environment_limitation` in `netlib-tests/test_support.h`). Helper-process failures
and OS table query failures are always test failures, with or without the flag.

The ownership tests use real loopback sockets and, for some cases, a helper child process started
from the same executable. Helpers run in a kill-on-close job object that they join during
`CreateProcessW` itself (`PROC_THREAD_ATTRIBUTE_JOB_LIST`), so a test process that dies at any
point after creating a helper, even before resuming it, takes the helper down with it. Helpers
inherit only their own pipe handles and must report readiness within 10 seconds. A helper status
line is complete only when terminated by LF (one immediately preceding CR is accepted as part of
the terminator) and carries at most 256 payload bytes; longer input, an unterminated prefix, or
output that ends or times out before a terminator is a test failure and is never parsed. The tests
do not open the packet-filter driver or change routing.

Running the tests requires Windows 10 / Windows Server 2016 or newer (for the job-list process
attribute; on an older host the helper launch fails before any process is created). This is a
requirement of the test host only and does not change the supported platforms of the product.

When a dual-stack path is not isolated, the UNSUPPORTED reason states the stage the case reached:
the folding cases have already run the end-to-end IPv4 ownership check of this process's own
socket (its assertion results are reported separately, and the case does not establish
mapped-fold coverage), while the precedence cases stop before any ownership or precedence
assertion.

`DISABLED_NetlibFailureProbe.*` tests inject faults into the real case bodies; they are run only
as subprocesses by `ProcessLookupFailureProbeTest`, `ProcessLookupUnsupportedStageTest`, and
`ProcessLookupProbeExitTest`, which check their exit codes, output, and XML.
`DISABLED_HelperLifecycleProbe.HoldAtCreationBoundary` runs only as the parent subprocess of
`HelperLifecycleTest`, which terminates it at the process-creation boundary and verifies that the
still-suspended helper exits.

The ownership memo, dual-stack fold, and routing tests (`*OwnerMemo*`, `OwnerRoutingPolicyTest.*`)
are deterministic. They run `process_lookup`'s production table ingestion and row enrichment over
scripted owner-module rows and owner resolution supplied through its `Source` template parameter
(`netlib/test/iphelper/fake_ownership_source.h`), and the production routing decisions in
`netlib/src/proxy/process_routing_policy.h`. They use no sockets, helper processes, or driver, and
never report UNSUPPORTED. Parameterized cases are prefixed by their instantiation name, so filter
them with `--gtest_filter=*OwnerMemo*:*OwnerRouting*`.

Memo allocation failures are covered at every allocation of every ingestion loop and of the
production memo type with its default allocator. `DISABLED_OwnerMemoAllocationProbe` (one case per
loop, through the fake source's counting allocator) and `DISABLED_OwnerMemoDefaultAllocatorProbe`
(through the test host's armed global `operator new`, `netlib-tests/allocation_fault.cpp`) run only
as subprocesses of `OwnerMemoAllocationProbeTest` and `OwnerMemoDefaultAllocatorTest`, which check
the child's exit code and output: an allocation failure that reached a `noexcept` function would
terminate the child instead of failing a test. The global `operator new` replacement is a
pass-through to `malloc` unless a probe arms it for its own thread.

Device-path conversion (`QueryDosDeviceW` in production) also goes through the `Source`
(`convert_to_device_path`): the fake source converts `X:\...` deterministically to
`\Device\FakeVolumeX\...` and can be told to fail the next conversions, while the production
completeness rule (`owner_identity::has_complete_device_path`) still decides what is memoized. No
test depends on which drive letters exist on the host; `OwnerMemoMetadataTest` checks that the
production source keeps the Windows conversion.

## Portable native tests

`netlib/test/portable/run-portable-tests.sh` builds and runs the platform-independent part of the
native tests with the host C++20 compiler, GoogleTest, and the Microsoft GSL headers (on Ubuntu:
`apt-get install g++ libgtest-dev libmsgsl-dev`). It runs on Linux and other non-Windows hosts and
in the `portable-native-tests` job of `.github/workflows/native-tests.yml`:

```console
netlib/test/portable/run-portable-tests.sh
SANITIZE=1 netlib/test/portable/run-portable-tests.sh   # AddressSanitizer + UndefinedBehaviorSanitizer
CXX=clang++ netlib/test/portable/run-portable-tests.sh
```

- `netlib/test/proxy/dns_routing_policy_test.cpp` covers the global DNS routing decisions and
  the DNS server override syntax (`dns_routing_policy.h`). It is also part of `netlib-tests` on
  Windows.
- `netlib/test/proxy/dns_udp_multiplexer_test.cpp` covers the DNS proxy's shared UDP
  association (`dns_udp_multiplexer.h`): relay message IDs, mapping answers back to the client
  and the server it queried, truncation of oversized answers, and when the association is
  reopened. It is also part of `netlib-tests` on Windows.
- `netlib/test/proxy/udp_control_channel_test.cpp` covers when the TCP control connection of a
  SOCKS5 UDP association counts as closed (`udp_control_channel_policy.h`): the post-FIN grace on
  a plain TCP transport, the strict TLS behaviour, and the mapping of the poll results and of
  relay datagrams. It is also part of `netlib-tests` on Windows.
- `netlib/test/portable/dns_packet_redirect_test.cpp` drives real Ethernet/IP/UDP/TCP frames
  through the production `socks5_udp_local_redirect.h` and `tcp_local_redirect.h` exactly as the
  router's DNS handlers do, with the DNS relay's listener step in between, and checks every
  rewritten field, the SOCKS5 UDP datagram sent through the shared association, the source the
  client sees on the answer, and independently verified checksums. `winshim/` supplies
  the few Windows SDK declarations those headers need, and the script extracts the product
  `CNdisApi` checksum routines verbatim from `external/ndisapi/ndisapi/ndisapi.cpp` (the
  `wiresock/ndisapi` submodule, which must be checked out). The Windows Packet Filter
  driver, sockets, and the router class itself are not involved.
