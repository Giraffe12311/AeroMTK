#include <mach/mach_types.h>
#include <libkern/OSKextLib.h>

extern "C" {
kern_return_t _start(kmod_info_t* ki, void* data);
kern_return_t _stop(kmod_info_t* ki, void* data);

KMOD_EXPLICIT_DECL(org.aeromtk.AeroMTK, AEROMTK_VERSION, _start, _stop)

__attribute__((visibility("default")))
kmod_start_func_t* _realmain = nullptr;
__attribute__((visibility("default")))
kmod_stop_func_t* _antimain = nullptr;
__attribute__((visibility("default")))
int _kext_apple_cc = __APPLE_CC__;
}
