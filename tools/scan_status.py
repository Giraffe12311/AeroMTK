"""Read only allowlisted AeroMTK scan counters. No scan requests or file writes."""
import plistlib
import subprocess


def decode(word):
    if not word:
        return "none"
    source = {1: "WM", 2: "WA", 3: "data"}.get(word >> 24, "unknown")
    kind = (word >> 19) & 31
    tag = (word >> 18) & 1
    event = (word >> 12) & 63
    return f"{source} kind={kind} tagged={tag} event=0x{event:02x} bytes={word & 4095}"


def report(node):
    def read(key):
        value = node.get("aeromtk-" + key)
        return value if type(value) is int else None

    def fields(prefix, names):
        for name in names.split():
            value = read(prefix + name)
            if value is not None:
                yield f"{prefix}{name}={value}"

    yield from fields("", "online-scans cached-scans online-scan-busy online-scan-done online-scan-timeout online-scan-cancel")
    yield from fields("last-scan-", "ms batches chans seq-mismatch invalid-count budget-ms")
    yield from fields("scan-", "tx-wait tx-resumed submit-retries submit-timeouts away return deadline-hits")
    raw = "last-scan-raw-"
    if read(raw + "candidates") is None:
        yield "Raw counters unavailable. Requires 0.4.24 or later and a published sample."
        return
    yield from fields(raw, "wm wa data rx-events normal-mcu bad-event-len done-len padded wm-pre-cancel candidates routed accepted")
    for name in ("last", "done"):
        word = read(raw + name)
        if word is not None:
            print_ms = read(raw + name + "-ms")
            suffix = f" at {print_ms} ms" if word and print_ms is not None else ""
            yield f"{raw}{name}={decode(word)}{suffix}"


if __name__ == "__main__":
    nodes = plistlib.loads(subprocess.check_output(
        ["/usr/sbin/ioreg", "-a", "-r", "-c", "AeroMTK", "-l"]))
    if not nodes:
        raise SystemExit("No AeroMTK controller found")
    for node in nodes:
        print("\n".join(report(node)))
