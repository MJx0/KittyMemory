#pragma once

#include "dobby/dobby_internal.h"

#include "InterceptRouting/RoutingPlugin.h"

class NearBranchTrampolinePlugin : public RoutingPluginInterface {};

#if defined(__aarch64__) && !defined(__APPLE__)
inline bool g_enable_near_trampoline = true;
#else
inline bool g_enable_near_trampoline = false;
#endif

extern "C" PUBLIC inline void dobby_set_near_trampoline(bool enable) {
  g_enable_near_trampoline = enable;
}