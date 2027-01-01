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
};

struct PatchInfo
{
    std::string name;
    uintptr_t offset;
    bool enabled;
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
    };

    mutable std::mutex _mutex;
    uintptr_t _base = 0;
    size_t _size = 0;
    std::vector<Entry> _entries;

    Entry *find(const std::string &name);
    EPatchResult apply(Entry &entry, bool enabled);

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

    EPatchResult setEnabled(const std::string &name, bool enabled);
    EPatchResult toggle(const std::string &name);
    bool isEnabled(const std::string &name) const;
    bool disableAll();
    std::vector<PatchInfo> list() const;
};

#endif
