#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

namespace ProxiFyre::Setup
{
    inline bool IsActiveFseAdapter(const MIB_IF_ROW2& adapter)
    {
        return adapter.OperStatus == IfOperStatusUp &&
            (CompareStringOrdinal(adapter.Alias, -1, L"vEthernet (FSE HostVnic)", -1, TRUE) == CSTR_EQUAL ||
                CompareStringOrdinal(adapter.Alias, -1, L"vSwitch (FSE Switch)", -1, TRUE) == CSTR_EQUAL);
    }

    inline bool HasActiveFseAdapter()
    {
        PMIB_IF_TABLE2 adapters = nullptr;
        if (GetIfTable2(&adapters) != NO_ERROR)
            return false;

        bool found = false;
        for (ULONG index = 0; index < adapters->NumEntries; ++index)
        {
            if (IsActiveFseAdapter(adapters->Table[index]))
            {
                found = true;
                break;
            }
        }
        FreeMibTable(adapters);
        return found;
    }
}
