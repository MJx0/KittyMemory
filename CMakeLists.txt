cmake_minimum_required(VERSION 3.21)

project(KittyMemory)

if(NOT ANDROID OR NOT ANDROID_ABI STREQUAL "arm64-v8a")
    message(FATAL_ERROR "This fork targets Meta Quest: build with the Android NDK and ANDROID_ABI=arm64-v8a.")
endif()

add_subdirectory(example-android)
