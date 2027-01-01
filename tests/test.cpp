#include "KittyInclude.hpp"

#include <atomic>
#include <cstdio>
#include <dlfcn.h>
#include <thread>

using R = EPatchResult;
using Fn = long (*)(long);

static int gFails = 0;
static int gChecks = 0;

static void check(bool ok, const std::string &what)
{
    ++gChecks;
    if (!ok)
    {
        ++gFails;
        printf("FAIL %s\n", what.c_str());
    }
}

#define CHECK(x) check((x), #x)

static Fn gOriginal;
static long gCalls;

static long replacement(long value)
{
    ++gCalls;
    return gOriginal(value) + 100000;
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;

    void *lib = dlopen(argv[1], RTLD_NOW);
    if (!lib)
    {
        printf("%s\n", dlerror());
        return 2;
    }

    Dl_info info{};
    dladdr(dlsym(lib, "t_plain"), &info);
    const uintptr_t base = reinterpret_cast<uintptr_t>(info.dli_fbase);
    const ElfScanner elf = ElfScanner::createWithBase(base);
    const std::string id = KittyPatchManager::getBuildId(elf);
    const auto fn = [&](const char *name) { return reinterpret_cast<Fn>(dlsym(lib, name)); };
    const auto offset = [&](const char *name) { return reinterpret_cast<uintptr_t>(fn(name)) - base; };
    const auto bytes = [&](const char *name) {
        return KittyUtils::Data::toHex(reinterpret_cast<const void *>(fn(name)), 4);
    };

    KittyPatchManager manager;
    Fn unused = nullptr;
    CHECK(id.length() == 40);
    CHECK(manager.addHook("x", offset("t_plain"), bytes("t_plain"), replacement, &unused) == R::NoTarget);
    CHECK(manager.add("x", offset("t_plain"), bytes("t_plain"), "00") == R::NoTarget);
    CHECK(manager.setTarget(elf, "00") == R::WrongVersion);
    CHECK(manager.setTarget(ElfScanner(), id) == R::NoTarget);
    CHECK(manager.setTarget(elf, id) == R::Ok);

    const char *names[] = {"t_plain", "t_tiny", "t_adr", "t_adrp", "t_b", "t_cbz", "t_cbnz_w", "t_tbz",
                           "t_tbnz_high", "t_ldr_w", "t_ldr_x", "t_ldrsw", "t_ldr_s", "t_ldr_d", "t_ldr_q",
                           "t_prfm", "t_bti", "t_back"};
    const long inputs[] = {0, 1, 2, 3, 1l << 40, (1l << 40) + 1};

    for (const char *name : names)
    {
        std::vector<long> expected;
        for (long input : inputs)
            expected.push_back(fn(name)(input));

        const std::string tag = name;
        gOriginal = nullptr;
        const R result = manager.addHook(name, offset(name), bytes(name), replacement, &gOriginal);
        check(result == R::Ok && gOriginal, tag + " add: " + KittyPatchManager::resultString(result));
        if (result != R::Ok)
            continue;

        for (int round = 0; round < 3; ++round)
        {
            for (size_t i = 0; i < expected.size(); ++i)
                check(fn(name)(inputs[i]) == expected[i], tag + " off");

            check(manager.toggle(name) == R::Ok && manager.isEnabled(name), tag + " enable");
            for (size_t i = 0; i < expected.size(); ++i)
            {
                gCalls = 0;
                check(fn(name)(inputs[i]) == expected[i] + 100000 && gCalls == 1, tag + " on");
                check(gOriginal(inputs[i]) == expected[i], tag + " original");
            }
            check(manager.toggle(name) == R::Ok && !manager.isEnabled(name), tag + " disable");
        }
    }

    const auto callFlags = reinterpret_cast<long (*)(Fn, long, long)>(dlsym(lib, "call_flags"));
    const auto callBl = reinterpret_cast<long (*)(Fn, long)>(dlsym(lib, "call_bl"));
    Fn original = nullptr;
    CHECK(callFlags(fn("t_bcond"), 1, 1) == 2 && callFlags(fn("t_bcond"), 1, 2) == 1);
    CHECK(manager.addHook("bcond", offset("t_bcond"), bytes("t_bcond"), replacement, &original) == R::Ok);
    CHECK(callFlags(original, 1, 1) == 2);
    CHECK(callFlags(original, 1, 2) == 1);
    CHECK(callBl(fn("t_bl"), 1) == 110);
    CHECK(manager.addHook("bl", offset("t_bl"), bytes("t_bl"), replacement, &original) == R::Ok);
    CHECK(callBl(original, 1) == 110);

    CHECK(manager.addHook("udf", offset("t_udf"), bytes("t_udf"), replacement, &original) == R::UnsupportedCode);
    CHECK(manager.addHook("odd", offset("call_bl") + 2, KittyUtils::Data::toHex((void *)(base + offset("call_bl") + 2), 4),
                          replacement, &original) == R::InvalidPatch);
    CHECK(manager.addHook("t_plain", offset("call_bl"), bytes("call_bl"), replacement, &original) == R::DuplicateName);
    CHECK(manager.addHook("again", offset("t_plain"), bytes("t_plain"), replacement, &original) == R::Overlap);
    CHECK(manager.addHook("bytes", offset("call_bl"), "00000000", replacement, &original) == R::BytesMismatch);
    CHECK(manager.addHook("short", offset("call_bl"), "00", replacement, &original) == R::InvalidPatch);
    CHECK(manager.addHook("range", ~0ul - 2, bytes("call_bl"), replacement, &original) == R::InvalidPatch);
    CHECK(manager.toggle("missing") == R::NotFound);
    CHECK(manager.add("over", offset("t_bti") + 4, KittyUtils::Data::toHex((void *)(base + offset("t_bti") + 4), 4),
                      "1F2003D5") == R::Overlap);

    CHECK(manager.setTarget(elf, id) == R::Ok && manager.list().empty());

    const std::string plain = bytes("t_plain");
    CHECK(manager.add("patch", offset("t_plain"), plain, "00900191") == R::Ok);
    CHECK(manager.toggle("patch") == R::Ok && fn("t_plain")(0) == 102);
    CHECK(manager.disableAll() && fn("t_plain")(0) == 3);
    CHECK(manager.list().size() == 1 && !manager.list()[0].isHook);

    CHECK(manager.setTarget(elf, id) == R::Ok);
    CHECK(manager.addHook("live", offset("t_plain"), plain, replacement, &gOriginal) == R::Ok);
    CHECK(manager.list()[0].isHook);
    std::atomic<bool> stop{false};
    std::atomic<long> wrong{0}, off{0}, on{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i)
    {
        threads.emplace_back([&] {
            const Fn target = fn("t_plain");
            while (!stop)
            {
                const long value = target(0);
                if (value == 3)
                    ++off;
                else if (value == 100003)
                    ++on;
                else
                    ++wrong;
            }
        });
    }
    bool toggled = true;
    for (int i = 0; i < 2000; ++i)
        toggled = manager.toggle("live") == R::Ok && toggled;
    stop = true;
    for (auto &thread : threads)
        thread.join();
    CHECK(toggled);
    CHECK(wrong == 0);
    CHECK(off > 0 && on > 0);
    CHECK(manager.disableAll() && fn("t_plain")(0) == 3);

    printf("%d checks, %d failed (hook seen off %ld, on %ld times)\n", gChecks, gFails, off.load(), on.load());
    return gFails ? 1 : 0;
}
