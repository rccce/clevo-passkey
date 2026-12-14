#!/usr/bin/env python3
"""Clevo Synaptics 06cb:0078 USB transport probe, not a biometric driver."""
import argparse
import ctypes as C
import ctypes.util
import platform
import struct
import subprocess
import sys

VID, PID, REV = 0x06CB, 0x0078, 0x0154
INTERFACE = 0
EP_OUT, EP_IN = 0x01, 0x81
P = C.c_void_p
U8, U16 = C.c_uint8, C.c_uint16
USB_READS = {"device descriptor": (0x80, 6, 0x0100, 0, 18),
             "active configuration": (0x80, 8, 0, 0, 1),
             "device status": (0x80, 0, 0, 0, 2)}

class Descriptor(C.Structure):
    _fields_ = [(name, tp) for name, tp in zip(
        ("bLength", "bDescriptorType", "bcdUSB", "bDeviceClass", "bDeviceSubClass",
         "bDeviceProtocol", "bMaxPacketSize0", "idVendor", "idProduct", "bcdDevice",
         "iManufacturer", "iProduct", "iSerialNumber", "bNumConfigurations"),
        (U8, U8, U16, U8, U8, U8, U8, U16, U16, U16, U8, U8, U8, U8))]

class Failure(Exception):
    pass

def library_path():
    if platform.system() == "Darwin":
        try:
            prefix = subprocess.check_output(["brew", "--prefix", "libusb"],
                                             stderr=subprocess.DEVNULL, text=True).strip()
        except (OSError, subprocess.SubprocessError) as exc:
            raise Failure("找不到 Homebrew libusb。已有 Homebrew 时可运行 brew install libusb。") from exc
        return prefix + "/lib/libusb-1.0.dylib"
    return ctypes.util.find_library("usb-1.0") or "libusb-1.0.so.0"

class USB:
    def __init__(self):
        try:
            lib = C.CDLL(library_path())
        except OSError as exc:
            raise Failure(f"加载 libusb 失败: {exc}") from exc
        sig = {
            "init": (C.c_int, C.POINTER(P)),
            "exit": (None, P),
            "get_device_list": (C.c_ssize_t, P, C.POINTER(C.POINTER(P))),
            "free_device_list": (None, C.POINTER(P), C.c_int),
            "get_device_descriptor": (C.c_int, P, C.POINTER(Descriptor)),
            "open": (C.c_int, P, C.POINTER(P)),
            "close": (None, P),
            "claim_interface": (C.c_int, P, C.c_int),
            "release_interface": (C.c_int, P, C.c_int),
            "control_transfer": (C.c_int, P, U8, U8, U16, U16, C.POINTER(U8), U16, C.c_uint),
            "bulk_transfer": (C.c_int, P, U8, C.POINTER(U8), C.c_int, C.POINTER(C.c_int), C.c_uint),
            "error_name": (C.c_char_p, C.c_int),
        }
        for name, (restype, *argtypes) in sig.items():
            fn = getattr(lib, "libusb_" + name)
            fn.restype, fn.argtypes = restype, argtypes
            setattr(self, name, fn)

    def checked(self, value, step):
        if value < 0:
            raise Failure(f"{step}: {self.error_name(value).decode('ascii')} ({value})")
        return value

    def usb_read(self, handle, key):
        typ, req, value, ix, limit = USB_READS[key]
        buf = (U8 * limit)()
        rc = self.checked(self.control_transfer(handle, typ, req, value, ix, buf, limit, 1000), key)
        if rc != limit:
            raise Failure(f"{key}: 读到 {rc} 字节，需要 {limit}")
        return bytes(buf)

    def rom_reply(self, handle):
        # Pinned exact-model reference: rsd/fingerprint-06cb-0078, 3ed20e0,
        # proto/probe.py. Only this one fixed query is implemented.
        tx = (U8 * 1)(0x01)
        n = C.c_int()
        self.checked(self.bulk_transfer(handle, EP_OUT, tx, len(tx), C.byref(n), 3000), "RomInfo OUT")
        if n.value != 1:
            raise Failure(f"RomInfo OUT: 发送 {n.value} 字节，不重试")
        rx = (U8 * 1024)()
        n.value = 0
        self.checked(self.bulk_transfer(handle, EP_IN, rx, len(rx), C.byref(n), 3000), "RomInfo IN")
        if not 0 <= n.value <= len(rx):
            raise Failure("RomInfo IN: 传输长度无效")
        return bytes(rx[:n.value])


def decode_rom(reply):
    if len(reply) < 2:
        raise Failure(f"RomInfo: 短响应 ({len(reply)} 字节)")
    status = int.from_bytes(reply[:2], "little")
    if status != 0:
        raise Failure(f"RomInfo: 传感器回应了错误状态 0x{status:04x} ({len(reply)} 字节)")
    if len(reply) != 38:
        raise Failure(f"RomInfo: 收到 {len(reply)} 字节，不是预期的 38 字节")
    if tuple(reply[10:12]) != (6, 0x14):
        raise Failure(f"RomInfo: 收到未验证版本 {reply[10]}.{reply[11]}")
    return reply[10], reply[11], struct.unpack_from("<I", reply, 6)[0], reply[13], reply[17]


def find_target(usb, entries, count):
    matches = []
    for i in range(count):
        desc = Descriptor()
        if usb.get_device_descriptor(entries[i], C.byref(desc)) == 0 and (
                desc.idVendor, desc.idProduct) == (VID, PID):
            matches.append((entries[i], desc.bcdDevice))
    if len(matches) != 1:
        raise Failure(f"找到 {len(matches)} 个 06cb:0078；为避免选错设备，未打开任何设备")
    dev, rev = matches[0]
    if rev != REV:
        raise Failure(f"bcdDevice={rev:04x}，不是已确认的 0154；未打开设备")
    return dev

def probe(usb, claim=False, rom_info=False):
    ctx, handle, entries = P(), P(), C.POINTER(P)()
    usb.checked(usb.init(C.byref(ctx)), "libusb init")
    try:
        count = usb.checked(usb.get_device_list(ctx, C.byref(entries)), "枚举 USB")
        try:
            dev = find_target(usb, entries, count)
            usb.checked(usb.open(dev, C.byref(handle)), "打开 06cb:0078")
        finally:
            usb.free_device_list(entries, 1)
        try:
            desc = usb.usb_read(handle, "device descriptor")
            if desc[:2] != b"\x12\x01" or struct.unpack_from("<HHH", desc, 8) != (VID, PID, REV):
                raise Failure("实时描述符与预期不符；停止")
            print("live device descriptor: 06cb:0078 bcdDevice=0154")
            config = usb.usb_read(handle, "active configuration")[0]
            print(f"active configuration: {config}")
            status = int.from_bytes(usb.usb_read(handle, "device status"), "little")
            print(f"USB device status: 0x{status:04x} (standard request, not sensor protocol)")
            if claim or rom_info:
                if config != 1:
                    raise Failure("当前不是配置 1；未改配置，也未尝试占用接口")
                usb.checked(usb.claim_interface(handle, INTERFACE), "claim interface 0")
                try:
                    if rom_info:
                        major, minor, build, product, u1 = decode_rom(usb.rom_reply(handle))
                        print(f"sensor RomInfo: 38 bytes, status=0x0000, ROM={major}.{minor}, "
                              f"build={build}, product=0x{product:02x}, version-byte17=0x{u1:02x}")
                finally:
                    usb.checked(usb.release_interface(handle, INTERFACE), "release interface 0")
                print("interface 0: claim/release OK")
        finally:
            usb.close(handle)
    finally:
        usb.exit(ctx)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--claim", action="store_true",
                    help="额外尝试短暂打开接口 0 然后释放，不分离系统驱动")
    ap.add_argument("--rom-info", action="store_true",
                    help="打开接口 0 并发送一次同型号已验证的只读 ROM 查询")
    args = ap.parse_args()
    try:
        probe(USB(), args.claim, args.rom_info)
    except Failure as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
