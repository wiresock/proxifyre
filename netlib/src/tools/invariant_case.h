#pragma once

// Invariant Unicode uppercase for application-path matching. The engine folds each
// configured entry once, and each owner's name and path once, then compares the
// folded strings. The mapping is one UTF-16 code unit to one, like .NET
// ToUpperInvariant, which the validator and GUI use (ApplicationMatchPattern.IsMatch):
// "ß" stays "ß" and does not become "SS", so '?' always stands for exactly one code
// unit on both sides. The Windows path uses LCMapStringEx with LOCALE_NAME_INVARIANT
// and LCMAP_LINGUISTIC_CASING; a result whose length differs from the input is
// rejected in favor of the portable fallback. The fallback is used on non-Windows
// builds and if the API fails; it covers ASCII, Latin-1, Latin Extended A/B, Greek,
// Coptic, and Cyrillic. It is not a complete Unicode case mapper.

#include <string>

#ifdef _WIN32
#include <windows.h>
#endif

namespace tools::strings
{
    namespace detail
    {
        // 1:1 uppercase for a BMP code unit. Returns c unchanged when it has no mapping
        // here (ß included: it has no single-code-unit uppercase in ToUpperInvariant).
        [[nodiscard]] inline wchar_t simple_upper(const wchar_t c) noexcept
        {
            const auto u = static_cast<unsigned int>(c);

            // ASCII
            if (u >= 'a' && u <= 'z')
                return static_cast<wchar_t>(u - ('a' - 'A'));

            // Latin-1 supplement (skip ×, ÷, and ß, which ToUpperInvariant leaves unchanged)
            if (u >= 0x00E0 && u <= 0x00F6)
                return static_cast<wchar_t>(u - 0x20);
            if (u >= 0x00F8 && u <= 0x00FE)
                return static_cast<wchar_t>(u - 0x20);
            if (u == 0x00B5) // micro sign → Greek MU
                return L'\u039C';
            if (u == 0x00FF)
                return L'\u0178';

            // Latin Extended-A: even/odd pairs, with the documented exceptions.
            if (u >= 0x0100 && u <= 0x012F)
                return static_cast<wchar_t>(u & 1u ? u - 1u : u);
            if (u == 0x0131) // dotless i → I
                return L'I';
            if (u >= 0x0132 && u <= 0x0137)
                return static_cast<wchar_t>(u & 1u ? u - 1u : u);
            if (u >= 0x0139 && u <= 0x0148)
                return static_cast<wchar_t>(u & 1u ? u : u - 1u); // odd is upper in this run
            if (u >= 0x014A && u <= 0x0177)
                return static_cast<wchar_t>(u & 1u ? u - 1u : u);
            if (u == 0x017A || u == 0x017C || u == 0x017E)
                return static_cast<wchar_t>(u - 1u);
            if (u == 0x017F) // long s → S
                return L'S';

            // Latin Extended-B (common pairs and a few specials)
            if (u == 0x01DD) // turned e → U+018E, not the preceding code point
                return L'\u018E';
            if (u >= 0x0180 && u <= 0x024F)
            {
                switch (u)
                {
                case 0x0183: case 0x0185: case 0x0188: case 0x018C:
                case 0x0192: case 0x0199: case 0x01A1: case 0x01A3:
                case 0x01A5: case 0x01A8: case 0x01AD: case 0x01B0:
                case 0x01B4: case 0x01B6: case 0x01B9: case 0x01BD:
                case 0x01C5: case 0x01C6: case 0x01C8: case 0x01C9:
                case 0x01CB: case 0x01CC: case 0x01CE: case 0x01D0:
                case 0x01D2: case 0x01D4: case 0x01D6: case 0x01D8:
                case 0x01DA: case 0x01DC: case 0x01DF:
                case 0x01E1: case 0x01E3: case 0x01E5: case 0x01E7:
                case 0x01E9: case 0x01EB: case 0x01ED: case 0x01EF:
                case 0x01F2: case 0x01F3: case 0x01F5: case 0x01F9:
                case 0x01FB: case 0x01FD: case 0x01FF:
                case 0x0201: case 0x0203: case 0x0205: case 0x0207:
                case 0x0209: case 0x020B: case 0x020D: case 0x020F:
                case 0x0211: case 0x0213: case 0x0215: case 0x0217:
                case 0x0219: case 0x021B: case 0x021D: case 0x021F:
                case 0x0223: case 0x0225: case 0x0227: case 0x0229:
                case 0x022B: case 0x022D: case 0x022F: case 0x0231:
                case 0x0233: case 0x023C: case 0x0242: case 0x0247:
                case 0x0249: case 0x024B: case 0x024D: case 0x024F:
                    // Most of these are lowercase of (c-1); the title/lower triples are special.
                    if (u == 0x01C6 || u == 0x01C9 || u == 0x01CC || u == 0x01F3)
                        return static_cast<wchar_t>(u - 2u);
                    if (u == 0x01C5 || u == 0x01C8 || u == 0x01CB || u == 0x01F2)
                        return static_cast<wchar_t>(u - 1u);
                    if (u == 0x0188 || u == 0x018C || u == 0x0192 || u == 0x0199 ||
                        u == 0x01A8 || u == 0x01AD || u == 0x01B0 || u == 0x01B9 ||
                        u == 0x01BD || u == 0x023C || u == 0x0242)
                        return static_cast<wchar_t>(u - 1u);
                    return static_cast<wchar_t>(u - 1u);
                case 0x01F0: // ǰ has no 1:1 uppercase in BMP (J + caron); leave as-is
                    return c;
                default:
                    break;
                }
            }

            // Greek and Coptic
            if (u == 0x03C2 || u == 0x03C3) // final / medial sigma → Σ
                return L'\u03A3';
            if (u >= 0x03B1 && u <= 0x03C1)
                return static_cast<wchar_t>(u - 0x20);
            if (u >= 0x03C4 && u <= 0x03CB)
                return static_cast<wchar_t>(u - 0x20);
            if (u == 0x03AC)
                return L'\u0386';
            if (u == 0x03AD)
                return L'\u0388';
            if (u == 0x03AE)
                return L'\u0389';
            if (u == 0x03AF)
                return L'\u038A';
            if (u == 0x03CC)
                return L'\u038C';
            if (u == 0x03CD)
                return L'\u038E';
            if (u == 0x03CE)
                return L'\u038F';
            if (u == 0x03D0) // beta symbol
                return L'\u0392';
            if (u == 0x03D1)
                return L'\u0398';
            if (u == 0x03D5)
                return L'\u03A6';
            if (u == 0x03D6)
                return L'\u03A0';
            if (u >= 0x03E3 && u <= 0x03EF)
                return static_cast<wchar_t>(u & 1u ? u - 1u : u);

            // Cyrillic
            if (u >= 0x0430 && u <= 0x044F)
                return static_cast<wchar_t>(u - 0x20);
            if (u >= 0x0450 && u <= 0x045F)
                return static_cast<wchar_t>(u - 0x50);
            if (u >= 0x0460 && u <= 0x0481)
                return static_cast<wchar_t>(u & 1u ? u - 1u : u);
            if (u >= 0x048B && u <= 0x04BF)
                return static_cast<wchar_t>(u & 1u ? u - 1u : u);
            if (u >= 0x04C2 && u <= 0x04CE)
                return static_cast<wchar_t>(u & 1u ? u : u - 1u);
            if (u == 0x04CF)
                return L'\u04C0';
            if (u >= 0x04D0 && u <= 0x04FF)
                return static_cast<wchar_t>(u & 1u ? u - 1u : u);
            if (u >= 0x0500 && u <= 0x052F)
                return static_cast<wchar_t>(u & 1u ? u - 1u : u);

            return c;
        }
    }

    /// Uppercases @p value with the invariant Unicode mapping used for path matching.
    [[nodiscard]] inline std::wstring to_upper_invariant(std::wstring value)
    {
#ifdef _WIN32
        if (!value.empty())
        {
            const DWORD flags = LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING;
            const int needed = ::LCMapStringEx(LOCALE_NAME_INVARIANT, flags,
                value.c_str(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr, 0);
            if (needed > 0)
            {
                std::wstring upper(static_cast<std::size_t>(needed), L'\0');
                const int written = ::LCMapStringEx(LOCALE_NAME_INVARIANT, flags,
                    value.c_str(), static_cast<int>(value.size()), upper.data(), needed,
                    nullptr, nullptr, 0);
                // Keep the 1:1 mapping the validator assumes; anything else falls back.
                if (written > 0 && static_cast<std::size_t>(written) == value.size())
                {
                    upper.resize(static_cast<std::size_t>(written));
                    // ToUpperInvariant has no uppercase for ß; never let it become U+1E9E.
                    for (std::size_t i = 0; i < value.size(); ++i)
                    {
                        if (value[i] == L'\u00DF')
                            upper[i] = L'\u00DF';
                    }
                    return upper;
                }
            }
        }
        else
        {
            return value;
        }
#endif
        for (auto& c : value)
            c = detail::simple_upper(c);
        return value;
    }
}
