#pragma once

#include "KittyUtils.hpp"
#include "KittyMemory.hpp"
#include "MemoryPatch.hpp"
#include "KittyScanner.hpp"
#include "KittyAsm.hpp"
#include "KittyPtrValidator.hpp"
#include "KittyIOFile.hpp"
#include "KittyHook.hpp"
#include "KittyPatchManager.hpp"

#ifdef __ANDROID__
using KittyMemory::ProcMap;
using KittyMemory::ProcStatus;
using KittyMemory::EProcMapFilter;
using KittyScanner::RegisterNativeFn;
using KittyScanner::ElfScanner;
using KittyScanner::LinkerScanner;
using KittyScanner::EScanElfType;
using KittyScanner::EScanElfFilter;
using KittyScanner::kitty_soinfo_t;
using KittyScanner::NativeBridgeScanner;
using KittyScanner::nbItf_data_t;
using KittyScanner::KT_JNICallType;
using KittyScanner::NativeBridgeLinker;

#elif __APPLE__
#include "writeData.hpp"
using KittyMemory::mem_range_info_t;
using KittyMemory::EMemRegionFilter;
using KittyScanner::MachOImage;
#endif
