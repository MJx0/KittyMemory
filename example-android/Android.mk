LOCAL_PATH := $(call my-dir)
KITTYMEMORY_EXAMPLE_PATH := $(LOCAL_PATH)

KITTYMEMORY_PATH = $(LOCAL_PATH)/../KittyMemory
KITTYMEMORY_SRC = $(subst $(LOCAL_PATH),.,$(wildcard $(KITTYMEMORY_PATH)/*.cpp))

# Disable keystone support
KT_DISABLE_KEYSTONE ?= false
KT_DISABLE_DOBBY ?= false

## Keystone static lib link
ifeq ($(KT_DISABLE_KEYSTONE),false)
include $(CLEAR_VARS)
LOCAL_MODULE    := Keystone
LOCAL_SRC_FILES := $(KITTYMEMORY_PATH)/Deps/Keystone/libs-android/$(TARGET_ARCH_ABI)/libkeystone.a
include $(PREBUILT_STATIC_LIBRARY)
endif

ifeq ($(KT_DISABLE_DOBBY),false)
include $(KITTYMEMORY_PATH)/Deps/Dobby/Android.mk
endif

## Example lib
include $(CLEAR_VARS)

LOCAL_PATH := $(KITTYMEMORY_EXAMPLE_PATH)
LOCAL_MODULE := KittyMemoryExample

# add -DkITTYMEMORY_DEBUG for debug outputs
LOCAL_CPPFLAGS += -std=c++17 -fno-rtti -DkITTYMEMORY_DEBUG

LOCAL_SRC_FILES := example.cpp $(KITTYMEMORY_SRC)

## add keystone
ifeq ($(KT_DISABLE_KEYSTONE),false)
LOCAL_STATIC_LIBRARIES := Keystone
else
LOCAL_CPPFLAGS += -DkNO_KEYSTONE
endif

ifeq ($(KT_DISABLE_DOBBY),false)
LOCAL_STATIC_LIBRARIES += Dobby
else
LOCAL_CPPFLAGS += -DkNO_DOBBY
endif

include $(BUILD_SHARED_LIBRARY)