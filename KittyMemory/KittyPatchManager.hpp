#pragma once

#ifdef __ANDROID__

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "KittyScanner.hpp"
#include "MemoryPatch.hpp"

enum class EPatchResult
{
    Ok = 0,
    NoTarget,
    WrongVersion,
    InvalidPatch,
    DuplicateName,
    Overlap,
    BytesMismatch,
    NotFound,
    WriteFailed,
    UnsupportedCode,
    NoMemoryNearby,
};

struct PatchInfo
{
    std::string name;
    uintptr_t offset;
    bool enabled;
    bool isHook;
};

class KittyPatchManager
{
private:
    struct Entry
    {
        std::string name;
        uintptr_t offset;
        MemoryPatch patch;
        bool enabled;
        bool isHook;
    };

    mutable std::mutex _mutex;
    uintptr_t _base = 0;
    size_t _size = 0;
    std::vector<Entry> _entries;

    Entry *find(const std::string &name);
    bool overlaps(uintptr_t address, size_t size) const;
    EPatchResult validate(const std::string &name, uintptr_t offset, std::string &originalHex, size_t size);
    EPatchResult apply(Entry &entry, bool enabled);

#if defined(__aarch64__) && !defined(kNO_DOBBY)
    EPatchResult addHookImpl(const std::string &name,
                             uintptr_t offset,
                             std::string originalHex,
                             void *replacement,
                             void **original);
#endif

public:
    KittyPatchManager() = default;
    KittyPatchManager(const KittyPatchManager &) = delete;
    KittyPatchManager &operator=(const KittyPatchManager &) = delete;

    static std::string getBuildId(const KittyScanner::ElfScanner &elf);
    static const char *resultString(EPatchResult result);

    EPatchResult setTarget(const KittyScanner::ElfScanner &elf, const std::string &expectedBuildId);

    EPatchResult add(const std::string &name,
                     uintptr_t offset,
                     std::string originalHex,
                     std::string patchHex);

#if defined(__aarch64__) && !defined(kNO_DOBBY)
    template <typename R, typename... Args>
    EPatchResult addHook(const std::string &name,
                         uintptr_t offset,
                         const std::string &originalHex,
                         R (*replacement)(Args...),
                         R (**original)(Args...))
    {
        void *address = nullptr;
        const EPatchResult result =
            addHookImpl(name, offset, originalHex, reinterpret_cast<void *>(replacement), &address);
        if (result == EPatchResult::Ok && original)
            *original = reinterpret_cast<R (*)(Args...)>(address);
        return result;
    }
#endif

    EPatchResult setEnabled(const std::string &name, bool enabled);
    EPatchResult toggle(const std::string &name);
    bool isEnabled(const std::string &name) const;
    bool disableAll();
    std::vector<PatchInfo> list() const;
};

#endif
