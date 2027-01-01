#pragma once

#include "dobby/common.h"
#include "InterceptRouting/InterceptRouting.h"
#include "TrampolineBridge/ClosureTrampolineBridge/ClosureTrampoline.h"

struct InlineHookRouting : InterceptRouting {
  addr_t fake_func;

  InlineHookRouting(Interceptor::Entry *entry, addr_t fake_func) : InterceptRouting(entry), fake_func(fake_func) {
  }

  ~InlineHookRouting() = default;

  addr_t TrampolineTarget() override {
    return fake_func;
  }

  void BuildRouting() {
    __FUNC_CALL_TRACE__();

    GenerateTrampoline();

    GenerateRelocatedCode();

    BackupOriginCode();
  }
};

PUBLIC inline int DobbyHook(void *address, void *fake_func, void **out_origin_func) {
  __FUNC_CALL_TRACE__();
  if (!address || !fake_func) {
    ERROR_LOG("address is 0x0");
    return -1;
  }

  features::apple::arm64e_pac_strip(address);
  features::apple::arm64e_pac_strip(fake_func);
  features::android::make_memory_readable(address, 4);

  DEBUG_LOG("----- [DobbyHook: %p] -----", address);

  auto entry = gInterceptor.find((addr_t)address);
  if (entry) {
    ERROR_LOG("%p already been hooked.", address);
    return -1;
  }

  entry = new Interceptor::Entry((addr_t)address);
  entry->fake_func_addr = (addr_t)fake_func;

  auto routing = new InlineHookRouting(entry, (addr_t)fake_func);
  routing->BuildRouting();
  entry->routing = routing;

  if (routing->error) {
    ERROR_LOG("build routing error.");
    return -1;
  }

  if (out_origin_func) {
    *out_origin_func = (void *)entry->relocated.addr();
    features::apple::arm64e_pac_strip_and_sign(*out_origin_func);
  }

  routing->Active();
  if (routing->error) {
    ERROR_LOG("active routing error.");
    return -1;
  }

  gInterceptor.add(entry);

  return 0;
}

PUBLIC inline int DobbyPrepareHook(void *address, void *fake_func, void **out_origin_func, uint8_t *out_patch,
                                   uint32_t *patch_size) {
  __FUNC_CALL_TRACE__();
  if (!address || !fake_func || !out_origin_func || !out_patch || !patch_size) {
    ERROR_LOG("invalid argument");
    return -1;
  }

  features::apple::arm64e_pac_strip(address);
  features::apple::arm64e_pac_strip(fake_func);
  features::android::make_memory_readable(address, 4);

  if (gInterceptor.find((addr_t)address)) {
    ERROR_LOG("%p already been hooked.", address);
    return -1;
  }

  Interceptor::Entry entry((addr_t)address);
  entry.fake_func_addr = (addr_t)fake_func;

  InlineHookRouting routing(&entry, (addr_t)fake_func);
  if (routing.GenerateTrampoline())
    routing.GenerateRelocatedCode();

  if (routing.error || routing.trampoline_size() > *patch_size) {
    ERROR_LOG("build routing error.");
    return -1;
  }

  *patch_size = (uint32_t)routing.trampoline_size();
  memcpy(out_patch, (void *)routing.trampoline_addr(), *patch_size);
  *out_origin_func = (void *)entry.relocated.addr();
  features::apple::arm64e_pac_strip_and_sign(*out_origin_func);
  return 0;
}
