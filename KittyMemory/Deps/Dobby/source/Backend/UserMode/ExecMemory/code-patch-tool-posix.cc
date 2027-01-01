
#include "dobby/dobby_internal.h"

#include <unistd.h>
#include <sys/mman.h>
#include <string.h>

#if !defined(__APPLE__)
PUBLIC int DobbyCodePatch(void *address, uint8_t *buffer, uint32_t buffer_size) {
#if defined(__ANDROID__) || defined(__linux__)
  int page_size = (int)sysconf(_SC_PAGESIZE);
  uintptr_t patch_page = ALIGN_FLOOR(address, page_size);
  uintptr_t patch_end_page = ALIGN_CEIL((uintptr_t)address + buffer_size, page_size);
  size_t patch_size = patch_end_page - patch_page;

  // change page permission as rwx
  if (!address || !buffer_size || mprotect((void *)patch_page, patch_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
    ERROR_LOG("make %p writable failed", address);
    return -1;
  }

  // patch buffer
  memcpy(address, buffer, buffer_size);

  // restore page permission
  mprotect((void *)patch_page, patch_size, PROT_READ | PROT_EXEC);

  addr_t clear_start_ = (addr_t)address;
  ClearCache((void *)clear_start_, (void *)(clear_start_ + buffer_size));
#endif
  return 0;
}

#endif