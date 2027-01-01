#include "KittyHook.hpp"

#if defined(__ANDROID__) && defined(__aarch64__) && !defined(kNO_DOBBY)

#include <mutex>
#include <sys/auxv.h>

#include "Deps/Dobby/include/dobby.h"
#include "KittyMemory.hpp"

namespace
{
    constexpr unsigned long kHwcap2Bti = 1ul << 17;

    bool isBti(uint32_t ins)
    {
        return (ins & 0xFFFFFF3Fu) == 0xD503241Fu;
    }

    bool isPacEntry(uint32_t ins)
    {
        return ins == 0xD503233Fu || ins == 0xD503237Fu;
    }
}

KittyHook::EHookResult KittyHook::prepare(uintptr_t target, void *replacement, Hook &out)
{
    if (!target || (target & 3) || !replacement)
        return EHookResult::InvalidArgument;

    uint32_t ins = 0;
    if (!KittyMemory::memRead(target, &ins, sizeof(ins)))
        return EHookResult::InvalidArgument;

    if (isPacEntry(ins) && (getauxval(AT_HWCAP2) & kHwcap2Bti))
        return EHookResult::UnsupportedCode;

    if (isBti(ins))
    {
        target += 4;
        if (!KittyMemory::memRead(target, &ins, sizeof(ins)))
            return EHookResult::InvalidArgument;
    }

    if ((ins >> 16) == 0)
        return EHookResult::UnsupportedCode;

    static std::mutex mutex;
    std::lock_guard<std::mutex> lock(mutex);

    uint32_t jump = 0;
    uint32_t size = sizeof(jump);
    void *original = nullptr;
    dobby_set_near_trampoline(true);
    if (DobbyPrepareHook(reinterpret_cast<void *>(target),
                         replacement,
                         &original,
                         reinterpret_cast<uint8_t *>(&jump),
                         &size) != 0 ||
        size != sizeof(jump))
        return EHookResult::NoMemoryNearby;

    out.address = target;
    out.jump = jump;
    out.original = original;
    return EHookResult::Ok;
}

#endif
