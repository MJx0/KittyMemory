#pragma once

#if defined(__ANDROID__) && defined(__aarch64__) && !defined(kNO_DOBBY)

#include <cstdint>

namespace KittyHook
{
    enum class EHookResult
    {
        Ok = 0,
        InvalidArgument,
        UnsupportedCode,
        NoMemoryNearby,
    };

    struct Hook
    {
        uintptr_t address = 0;
        uint32_t jump = 0;
        void *original = nullptr;
    };

    EHookResult prepare(uintptr_t target, void *replacement, Hook &out);
}

#endif
