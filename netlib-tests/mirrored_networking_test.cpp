#include "pch.h"

#include "../ProxiFyreSetupBootstrapper/MirroredNetworking.h"

namespace
{
    TEST(SetupNetworkingTest, OnlyActiveFseAdaptersTriggerTheHint)
    {
        using ProxiFyre::Setup::IsActiveFseAdapter;
        MIB_IF_ROW2 adapter{};
        adapter.OperStatus = IfOperStatusUp;
        EXPECT_FALSE(IsActiveFseAdapter(adapter));
        wcscpy_s(adapter.Alias, L"vEthernet (WSL)");
        EXPECT_FALSE(IsActiveFseAdapter(adapter));
        wcscpy_s(adapter.Alias, L"vSwitch (FSE Switch)-filter");
        EXPECT_FALSE(IsActiveFseAdapter(adapter));
        wcscpy_s(adapter.Alias, L"vEthernet (FSE HostVnic)");
        EXPECT_TRUE(IsActiveFseAdapter(adapter));
        wcscpy_s(adapter.Alias, L"vSwitch (FSE Switch)");
        EXPECT_TRUE(IsActiveFseAdapter(adapter));
        adapter.OperStatus = IfOperStatusDown;
        EXPECT_FALSE(IsActiveFseAdapter(adapter));
    }
}
