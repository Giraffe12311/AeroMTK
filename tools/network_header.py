"""Expose the occupied network interface and controller slots in a build-local SDK overlay."""
from pathlib import Path
import re
import sys


def overlay(public, sdk):
    # Preserve the public class layout. Only substitute verified virtual declarations.
    enum = re.search(r"enum IOMbufServiceClass\s*\{[^}]+\};", sdk)
    if not enum:
        raise ValueError("MacKernelSDK lacks IOMbufServiceClass")
    guard = "#define _IONETWORKINTERFACE_H"
    if public.count(guard) != 1:
        raise ValueError("Unexpected public SDK include guard")
    public = public.replace(guard, guard + "\n" + enum.group() + "\nstruct IOMbufQueue;")
    names = ("configureOutputPullModel", "configureInputPacketPolling",
             "reportDataTransferRates", "dequeueOutputPackets",
             "dequeueOutputPacketsWithServiceClass", "enqueueInputPacket")
    for slot, name in enumerate(names, 5):
        pattern = (rf"virtual\s+(?:IOReturn|void)\s+{name}\s*\([^;]*\);\s*"
                   rf"OSMetaClassDeclareReservedUsed\(IONetworkInterface,\s*{slot}\);")
        decl = re.findall(pattern, sdk)
        if len(decl) != 1:
            raise ValueError(f"Unexpected SDK declaration for {name}")
        placeholder = rf"OSMetaClassDeclareReservedUnused\(\s*IONetworkInterface,\s*{slot}\);"
        public, count = re.subn(placeholder, decl[0], public)
        if count != 1:
            raise ValueError(f"Unexpected public SDK slot {slot}")
    return public


def controller_overlay(public):
    # Expose the four occupied IONetworkController slots on macOS 27.2.
    declarations = """public:
    virtual IOReturn outputStart(IONetworkInterface *interface, IOOptionBits options);
    virtual IOReturn setInputPacketPollingEnable(IONetworkInterface *interface, bool enabled);
    virtual void pollInputPackets(IONetworkInterface *interface, uint32_t maxCount, struct IOMbufQueue *pollQueue, void *context);
    virtual IOReturn networkInterfaceNotification(IONetworkInterface *interface, uint32_t type, void *argument);
"""
    for slot in range(2, 6):
        pattern = rf"(?m)^    OSMetaClassDeclareReservedUnused\( IONetworkController,  {slot}\);"
        replacement = (declarations if slot == 2 else "") + (
            f"    OSMetaClassDeclareReservedUsed( IONetworkController,  {slot});")
        public, count = re.subn(pattern, replacement, public)
        if count != 1:
            raise ValueError(f"Unexpected controller layout for slot {slot}")
    return public


if __name__ == "__main__":
    base = Path("IOKit/network")
    public, sdk, out = (Path(root) / base for root in sys.argv[1:])
    out.mkdir(parents=True, exist_ok=True)
    interface = "IONetworkInterface.h"
    controller = "IONetworkController.h"
    (out / interface).write_text(overlay((public / interface).read_text(),
                                        (sdk / interface).read_text()))
    (out / controller).write_text(controller_overlay((public / controller).read_text()))
