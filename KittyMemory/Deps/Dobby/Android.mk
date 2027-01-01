DOBBY_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_PATH := $(DOBBY_PATH)
LOCAL_MODULE := Dobby
LOCAL_C_INCLUDES := $(LOCAL_PATH) $(LOCAL_PATH)/include $(LOCAL_PATH)/source $(LOCAL_PATH)/source/dobby $(LOCAL_PATH)/external $(LOCAL_PATH)/external/logging
LOCAL_CFLAGS := -O2 -w -fvisibility=hidden -fno-stack-protector -fno-common -DDOBBY_LOGGING_DISABLE -DBUILD_WITH_TRAMPOLINE_ASM -D__DOBBY_BUILD_VERSION__=\"Dobby-KittyMemory\"
LOCAL_CPPFLAGS := -std=gnu++17 -fno-exceptions -fno-rtti -fvisibility-inlines-hidden
LOCAL_SRC_FILES := \
    external/logging/logging.cc \
    source/Backend/UserMode/ExecMemory/clear-cache-tool-all.c \
    source/Backend/UserMode/ExecMemory/code-patch-tool-posix.cc \
    source/Backend/UserMode/PlatformUtil/Linux/ProcessRuntime.cc \
    source/Backend/UserMode/UnifiedInterface/platform-posix.cc \
    source/InstructionRelocation/arm64/InstructionRelocationARM64.cc \
    source/InterceptRouting/InstrumentRouting/instrument_routing_handler.cpp \
    source/InterceptRouting/NearBranchTrampoline/near_trampoline_arm64.cc \
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/ClosureTrampolineARM64.cc \
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/closure_bridge_arm64.cc \
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/closure_bridge_arm64_asm.S \
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/closure_trampoline_arm64_asm.S \
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/helper_arm64.cc \
    source/TrampolineBridge/Trampoline/trampoline_arm64.cc \
    source/dobby.cpp

include $(BUILD_STATIC_LIBRARY)
