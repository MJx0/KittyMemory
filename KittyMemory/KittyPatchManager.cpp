#include "KittyPatchManager.hpp"

#ifdef __ANDROID__

#include <algorithm>
#include <cctype>
#include <cstring>
#include <utility>

#include "KittyHook.hpp"
#include "KittyUtils.hpp"

namespace
{
    bool parseHex(std::string hex, std::vector<uint8_t> &out)
    {
        if (!KittyUtils::String::validateHex(hex))
            return false;

        out.resize(hex.length() / 2);
        return KittyUtils::Data::fromHex(hex, out.data());
    }

    std::string normalizeId(std::string id)
    {
        if (!KittyUtils::String::validateHex(id))
            return "";

        std::transform(id.begin(), id.end(), id.begin(), [](unsigned char c) { return std::tolower(c); });
        return id;
    }

    bool memoryEquals(uintptr_t address, const std::string &hex)
    {
        std::vector<uint8_t> expected;
        if (!parseHex(hex, expected))
            return false;

        std::vector<uint8_t> current(expected.size());
        return KittyMemory::memRead(address, current.data(), current.size()) && current == expected;
    }
}

std::string KittyPatchManager::getBuildId(const KittyScanner::ElfScanner &elf)
{
    if (!elf.isValid())
        return "";

    for (const auto &phdr : elf.programHeaders())
    {
        if (phdr.p_type != PT_NOTE || phdr.p_filesz < sizeof(KT_ElfW(Nhdr)))
            continue;

        std::vector<uint8_t> notes(phdr.p_filesz);
        if (!KittyMemory::memRead(elf.loadBias() + phdr.p_vaddr, notes.data(), notes.size()))
            continue;

        const size_t align = phdr.p_align == 8 ? 8 : 4;
        const auto alignUp = [align](size_t value) { return (value + align - 1) & ~(align - 1); };

        size_t pos = 0;
        while (notes.size() - pos >= sizeof(KT_ElfW(Nhdr)))
        {
            KT_ElfW(Nhdr) note;
            memcpy(&note, &notes[pos], sizeof(note));

            const size_t namePos = pos + sizeof(note);
            if (note.n_namesz > notes.size() - namePos)
                break;

            const size_t descPos = alignUp(namePos + note.n_namesz);
            if (descPos > notes.size() || note.n_descsz > notes.size() - descPos)
                break;

            if (note.n_type == NT_GNU_BUILD_ID && note.n_descsz > 0 && note.n_namesz == 4 &&
                memcmp(&notes[namePos], "GNU", 4) == 0)
            {
                return normalizeId(KittyUtils::Data::toHex(&notes[descPos], note.n_descsz));
            }

            pos = alignUp(descPos + note.n_descsz);
            if (pos >= notes.size())
                break;
        }
    }

    return "";
}

const char *KittyPatchManager::resultString(EPatchResult result)
{
    switch (result)
    {
    case EPatchResult::Ok:
        return "ok";
    case EPatchResult::NoTarget:
        return "no target library";
    case EPatchResult::WrongVersion:
        return "wrong game version";
    case EPatchResult::InvalidPatch:
        return "invalid patch";
    case EPatchResult::DuplicateName:
        return "duplicate name";
    case EPatchResult::Overlap:
        return "overlaps another patch";
    case EPatchResult::BytesMismatch:
        return "unexpected bytes in memory";
    case EPatchResult::NotFound:
        return "patch not found";
    case EPatchResult::WriteFailed:
        return "memory write failed";
    case EPatchResult::UnsupportedCode:
        return "function cannot be hooked";
    case EPatchResult::NoMemoryNearby:
        return "no free memory near the function";
    }
    return "unknown";
}

KittyPatchManager::Entry *KittyPatchManager::find(const std::string &name)
{
    for (auto &entry : _entries)
    {
        if (entry.name == name)
            return &entry;
    }
    return nullptr;
}

EPatchResult KittyPatchManager::setTarget(const KittyScanner::ElfScanner &elf, const std::string &expectedBuildId)
{
    std::lock_guard<std::mutex> lock(_mutex);

    for (auto &entry : _entries)
    {
        const EPatchResult result = apply(entry, false);
        if (result != EPatchResult::Ok)
            return result;
    }

    _entries.clear();
    _base = 0;
    _size = 0;

    if (!elf.isValid())
        return EPatchResult::NoTarget;

    const std::string expected = normalizeId(expectedBuildId);
    if (expected.empty() || getBuildId(elf) != expected)
        return EPatchResult::WrongVersion;

    _base = elf.base();
    _size = elf.loadSize();
    return EPatchResult::Ok;
}

bool KittyPatchManager::overlaps(uintptr_t address, size_t size) const
{
    return std::any_of(_entries.begin(), _entries.end(), [address, size](const Entry &entry) {
        const uintptr_t start = entry.patch.get_TargetAddress();
        return address < start + entry.patch.get_PatchSize() && start < address + size;
    });
}

EPatchResult KittyPatchManager::validate(const std::string &name,
                                         uintptr_t offset,
                                         std::string &originalHex,
                                         size_t size)
{
    if (!_base)
        return EPatchResult::NoTarget;

    if (name.empty() || !KittyUtils::String::validateHex(originalHex) || originalHex.length() / 2 < size)
        return EPatchResult::InvalidPatch;

    const size_t originalSize = originalHex.length() / 2;
    if (offset >= _size || originalSize > _size - offset)
        return EPatchResult::InvalidPatch;

    if (find(name))
        return EPatchResult::DuplicateName;

    if (overlaps(_base + offset, size))
        return EPatchResult::Overlap;

    return memoryEquals(_base + offset, originalHex) ? EPatchResult::Ok : EPatchResult::BytesMismatch;
}

EPatchResult KittyPatchManager::add(const std::string &name,
                                    uintptr_t offset,
                                    std::string originalHex,
                                    std::string patchHex)
{
    std::lock_guard<std::mutex> lock(_mutex);

    if (!_base)
        return EPatchResult::NoTarget;

    if (!KittyUtils::String::validateHex(patchHex))
        return EPatchResult::InvalidPatch;

    const EPatchResult result = validate(name, offset, originalHex, patchHex.length() / 2);
    if (result != EPatchResult::Ok)
        return result;

    if (originalHex.length() != patchHex.length())
        return EPatchResult::InvalidPatch;

    MemoryPatch patch = MemoryPatch::createWithHex(_base + offset, patchHex);
    if (!patch.isValid())
        return EPatchResult::InvalidPatch;

    _entries.push_back({name, offset, std::move(patch), false, false});
    return EPatchResult::Ok;
}

#if defined(__aarch64__) && !defined(kNO_DOBBY)
EPatchResult KittyPatchManager::addHookImpl(const std::string &name,
                                            uintptr_t offset,
                                            std::string originalHex,
                                            void *replacement,
                                            void **original)
{
    std::lock_guard<std::mutex> lock(_mutex);

    EPatchResult result = validate(name, offset, originalHex, sizeof(uint32_t));
    if (result != EPatchResult::Ok)
        return result;

    KittyHook::Hook hook;
    switch (KittyHook::prepare(_base + offset, replacement, hook))
    {
    case KittyHook::EHookResult::Ok:
        break;
    case KittyHook::EHookResult::UnsupportedCode:
        return EPatchResult::UnsupportedCode;
    case KittyHook::EHookResult::NoMemoryNearby:
        return EPatchResult::NoMemoryNearby;
    default:
        return EPatchResult::InvalidPatch;
    }

    if (overlaps(hook.address, sizeof(hook.jump)))
        return EPatchResult::Overlap;

    MemoryPatch patch = MemoryPatch::createWithBytes(hook.address, &hook.jump, sizeof(hook.jump));
    if (!patch.isValid())
        return EPatchResult::InvalidPatch;

    *original = hook.original;
    _entries.push_back({name, offset, std::move(patch), false, true});
    return EPatchResult::Ok;
}
#endif

EPatchResult KittyPatchManager::apply(Entry &entry, bool enabled)
{
    if (entry.enabled == enabled)
        return EPatchResult::Ok;

    const std::string from = enabled ? entry.patch.get_OrigBytes() : entry.patch.get_PatchBytes();
    const std::string to = enabled ? entry.patch.get_PatchBytes() : entry.patch.get_OrigBytes();

    if (!memoryEquals(entry.patch.get_TargetAddress(), from))
        return EPatchResult::BytesMismatch;

    const bool written = enabled ? entry.patch.Modify() : entry.patch.Restore();
    if (!written || !memoryEquals(entry.patch.get_TargetAddress(), to))
        return EPatchResult::WriteFailed;

    entry.enabled = enabled;
    return EPatchResult::Ok;
}

EPatchResult KittyPatchManager::setEnabled(const std::string &name, bool enabled)
{
    std::lock_guard<std::mutex> lock(_mutex);
    Entry *entry = find(name);
    return entry ? apply(*entry, enabled) : EPatchResult::NotFound;
}

EPatchResult KittyPatchManager::toggle(const std::string &name)
{
    std::lock_guard<std::mutex> lock(_mutex);
    Entry *entry = find(name);
    return entry ? apply(*entry, !entry->enabled) : EPatchResult::NotFound;
}

bool KittyPatchManager::isEnabled(const std::string &name) const
{
    std::lock_guard<std::mutex> lock(_mutex);
    return std::any_of(_entries.begin(), _entries.end(), [&name](const Entry &entry) {
        return entry.name == name && entry.enabled;
    });
}

bool KittyPatchManager::disableAll()
{
    std::lock_guard<std::mutex> lock(_mutex);
    bool ok = true;
    for (auto &entry : _entries)
        ok = apply(entry, false) == EPatchResult::Ok && ok;
    return ok;
}

std::vector<PatchInfo> KittyPatchManager::list() const
{
    std::lock_guard<std::mutex> lock(_mutex);
    std::vector<PatchInfo> result;
    result.reserve(_entries.size());
    for (const auto &entry : _entries)
        result.push_back({entry.name, entry.offset, entry.enabled, entry.isHook});
    return result;
}

#endif
