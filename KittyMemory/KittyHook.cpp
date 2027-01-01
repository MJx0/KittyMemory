#include "KittyHook.hpp"

#if defined(__ANDROID__) && defined(__aarch64__)

#include <algorithm>
#include <cstring>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include "KittyMemory.hpp"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace
{
    constexpr uintptr_t kReach = 120u * 1024u * 1024u;
    constexpr uint32_t kBranchX17 = 0xD61F0220;
    constexpr uint32_t kNop = 0xD503201F;
    constexpr unsigned long kHwcap2Bti = 1ul << 17;

    int64_t signExtend(uint64_t value, unsigned bits)
    {
        const uint64_t sign = 1ull << (bits - 1);
        value &= (1ull << bits) - 1;
        return static_cast<int64_t>(value ^ sign) - static_cast<int64_t>(sign);
    }

    uint32_t encodeBranch(uintptr_t from, uintptr_t to)
    {
        const int64_t delta = static_cast<int64_t>(to) - static_cast<int64_t>(from);
        return 0x14000000u | (static_cast<uint32_t>(delta >> 2) & 0x03FFFFFFu);
    }

    bool isBti(uint32_t ins)
    {
        return (ins & 0xFFFFFF3Fu) == 0xD503241Fu;
    }

    bool isPacEntry(uint32_t ins)
    {
        return ins == 0xD503233Fu || ins == 0xD503237Fu;
    }

    class Emitter
    {
    private:
        struct Literal
        {
            size_t index;
            uint64_t value;
        };

        uintptr_t _base;
        std::vector<uint32_t> _code;
        std::vector<Literal> _literals;

    public:
        explicit Emitter(uintptr_t base) : _base(base) {}

        size_t position() const
        {
            return _code.size();
        }

        void emit(uint32_t ins)
        {
            _code.push_back(ins);
        }

        void loadAddress(uint32_t reg, uint64_t value)
        {
            _literals.push_back({_code.size(), value});
            emit(0x58000000u | reg);
        }

        void jumpAbsolute(uint64_t target)
        {
            loadAddress(17, target);
            emit(kBranchX17);
        }

        void jumpNear(uintptr_t target)
        {
            emit(encodeBranch(_base + _code.size() * 4, target));
        }

        const std::vector<uint32_t> &finish()
        {
            if (_code.size() & 1)
                emit(kNop);

            for (const auto &literal : _literals)
            {
                const uint32_t distance = static_cast<uint32_t>(_code.size() - literal.index);
                _code[literal.index] |= distance << 5;
                _code.push_back(static_cast<uint32_t>(literal.value));
                _code.push_back(static_cast<uint32_t>(literal.value >> 32));
            }
            _literals.clear();
            return _code;
        }
    };

    bool relocateLiteralLoad(uint32_t ins, uintptr_t pc, Emitter &out)
    {
        const uint32_t reg = ins & 0x1F;
        const uint64_t address = pc + signExtend(ins >> 5, 19) * 4;
        uint32_t load = 0;

        switch (ins >> 24)
        {
        case 0x18:
            load = 0xB9400000u;
            break;
        case 0x58:
            load = 0xF9400000u;
            break;
        case 0x98:
            load = 0xB9800000u;
            break;
        case 0x1C:
            load = 0xBD400000u;
            break;
        case 0x5C:
            load = 0xFD400000u;
            break;
        case 0x9C:
            load = 0x3DC00000u;
            break;
        case 0xD8:
            out.emit(kNop);
            return true;
        default:
            return false;
        }

        out.loadAddress(17, address);
        out.emit(load | (17u << 5) | reg);
        return true;
    }

    bool relocate(uint32_t ins, uintptr_t pc, Emitter &out)
    {
        if ((ins & 0x7C000000u) == 0x14000000u)
        {
            const uint64_t target = pc + signExtend(ins, 26) * 4;
            if (ins & 0x80000000u)
                out.loadAddress(30, pc + 4);
            out.jumpAbsolute(target);
            return true;
        }

        const bool conditional = (ins & 0xFF000000u) == 0x54000000u;
        const bool compare = (ins & 0x7E000000u) == 0x34000000u;
        const bool test = (ins & 0x7E000000u) == 0x36000000u;
        if (conditional || compare || test)
        {
            const unsigned bits = test ? 14 : 19;
            const uint32_t mask = ((1u << bits) - 1) << 5;
            const uint64_t target = pc + signExtend(ins >> 5, bits) * 4;
            out.emit((ins & ~mask) | (2u << 5));
            out.emit(0x14000003u);
            out.jumpAbsolute(target);
            return true;
        }

        if ((ins & 0x1F000000u) == 0x10000000u)
        {
            const int64_t offset = signExtend(((ins >> 3) & 0x1FFFFCu) | ((ins >> 29) & 3u), 21);
            const uint64_t address = (ins & 0x80000000u) ? (pc & ~0xFFFull) + offset * 4096 : pc + offset;
            out.loadAddress(ins & 0x1F, address);
            return true;
        }

        if ((ins & 0x3B000000u) == 0x18000000u)
            return relocateLiteralLoad(ins, pc, out);

        if ((ins >> 16) == 0)
            return false;

        out.emit(ins);
        return true;
    }

    void *mapAt(uintptr_t address, uintptr_t target, size_t size)
    {
        void *page = mmap(reinterpret_cast<void *>(address),
                          size,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                          -1,
                          0);
        if (page == MAP_FAILED)
            return nullptr;

        const uintptr_t got = reinterpret_cast<uintptr_t>(page);
        const uintptr_t distance = got > target ? got - target : target - got;
        if (distance <= kReach)
            return page;

        munmap(page, size);
        return nullptr;
    }

    void *allocateNear(uintptr_t target, size_t size)
    {
        const uintptr_t low = target > kReach + size ? target - kReach : size;
        const uintptr_t high = target + kReach;

        std::vector<uintptr_t> candidates;
        uintptr_t previousEnd = low;

        const auto consider = [&](uintptr_t start, uintptr_t end) {
            start = (std::max(start, low) + size - 1) & ~(size - 1);
            end = std::min(end, high) & ~(size - 1);
            if (start >= end || end - start < size)
                return;
            candidates.push_back(end <= target ? end - size : start);
        };

        for (const auto &map : KittyMemory::getAllMaps())
        {
            if (map.startAddress > previousEnd)
                consider(previousEnd, map.startAddress);
            previousEnd = std::max<uintptr_t>(previousEnd, map.endAddress);
        }
        if (previousEnd < high)
            consider(previousEnd, high);

        const auto distance = [target](uintptr_t value) { return value > target ? value - target : target - value; };
        std::sort(candidates.begin(), candidates.end(), [&](uintptr_t a, uintptr_t b) {
            return distance(a) < distance(b);
        });

        for (uintptr_t candidate : candidates)
        {
            if (void *page = mapAt(candidate, target, size))
                return page;
        }
        return nullptr;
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

    const size_t pageSize = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void *page = allocateNear(target, pageSize);
    if (!page)
        return EHookResult::NoMemoryNearby;

    const uintptr_t island = reinterpret_cast<uintptr_t>(page);
    Emitter emitter(island);
    emitter.jumpAbsolute(reinterpret_cast<uint64_t>(replacement));

    const size_t originalIndex = emitter.position();
    if (!relocate(ins, target, emitter))
    {
        munmap(page, pageSize);
        return EHookResult::UnsupportedCode;
    }
    emitter.jumpNear(target + 4);

    const auto &code = emitter.finish();
    const size_t codeSize = code.size() * sizeof(uint32_t);
    memcpy(page, code.data(), codeSize);

    if (mprotect(page, pageSize, PROT_READ | PROT_EXEC) != 0)
    {
        munmap(page, pageSize);
        return EHookResult::NoMemoryNearby;
    }
    __builtin___clear_cache(static_cast<char *>(page), static_cast<char *>(page) + codeSize);

    out.address = target;
    out.jump = encodeBranch(target, island);
    out.original = reinterpret_cast<void *>(island + originalIndex * 4);
    return EHookResult::Ok;
}

#endif
