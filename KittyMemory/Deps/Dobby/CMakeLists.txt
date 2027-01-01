cmake_minimum_required(VERSION 3.16)
project(KittyDobby LANGUAGES C CXX ASM)

add_library(dobby STATIC
    external/logging/logging.cc
    source/Backend/UserMode/ExecMemory/clear-cache-tool-all.c
    source/Backend/UserMode/ExecMemory/code-patch-tool-posix.cc
    source/Backend/UserMode/PlatformUtil/Linux/ProcessRuntime.cc
    source/Backend/UserMode/UnifiedInterface/platform-posix.cc
    source/InstructionRelocation/arm64/InstructionRelocationARM64.cc
    source/InterceptRouting/InstrumentRouting/instrument_routing_handler.cpp
    source/InterceptRouting/NearBranchTrampoline/near_trampoline_arm64.cc
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/ClosureTrampolineARM64.cc
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/closure_bridge_arm64.cc
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/closure_bridge_arm64_asm.S
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/closure_trampoline_arm64_asm.S
    source/TrampolineBridge/ClosureTrampolineBridge/arm64/helper_arm64.cc
    source/TrampolineBridge/Trampoline/trampoline_arm64.cc
    source/dobby.cpp
)

target_include_directories(dobby PRIVATE . include source source/dobby external external/logging)
target_compile_features(dobby PRIVATE cxx_std_17)
target_compile_definitions(dobby PRIVATE
    DOBBY_LOGGING_DISABLE
    BUILD_WITH_TRAMPOLINE_ASM
    __DOBBY_BUILD_VERSION__="Dobby-KittyMemory"
)
target_compile_options(dobby PRIVATE
    -w -fPIC -fvisibility=hidden -fno-stack-protector -fno-common
    $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions -fno-rtti -fvisibility-inlines-hidden>
)
