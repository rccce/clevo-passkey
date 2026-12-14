#!/usr/bin/env python3
"""Experimental Clevo 06cb:0078 macOS user-space one-frame capture. No OS authentication."""
import argparse
import ctypes as C
import hashlib
import platform
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from clevo0078 import USB, P, U8, INTERFACE, VID, PID, REV, Failure, find_target, library_path

sys.path.insert(0, str(Path(__file__).resolve().parent / "upstream"))
from synaptics0078 import calib_model, calibration, parsers, session, template

CAB_SHA = "b33eda1f698b34bc3c15da727c17c7858e7b3a6cf3bd140897f0798a129ff00d"
DLL_SHA = "19cada1495dab5bba970f3db424d2c04b9e6dfc2b533cb8149cbc7665ba9a707"
CAB_MAX, DLL_MAX = 4 << 20, 4 << 20
DLL_NAME = "synaWudfBioUsb.dll"
MODULE_OFFSET = 0x19CCA0
IMAGE_QUERY = bytes.fromhex("51 00 20 00 00")
EP_INT = 0x83
EXPECTED_CONFIGURATION = bytes.fromhex(
    "09023500010100a0320904000005ff0000000705010240000007058102400000"
    "07058202400000070583030800040705840310000a")

def checked_file(path, max_size):
    with open(path, "rb") as f:
        data = f.read(max_size + 1)
    if len(data) > max_size:
        raise Failure("Driver file exceeds the size limit")
    return data

def prep_payloads(path):
    data = checked_file(path, CAB_MAX)
    digest = hashlib.sha256(data).hexdigest()
    if digest == CAB_SHA:
        # The pinned official CAB is read via stdin and no archive member is written.
        if platform.system() != "Darwin":
            raise Failure("Cloud test uses the extracted DLL; CAB mode needs macOS bsdtar")
        data = subprocess.run(["/usr/bin/tar", "-xOf", "-", DLL_NAME], input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=15, check=True).stdout
    if len(data) > DLL_MAX or hashlib.sha256(data).hexdigest() != DLL_SHA:
        raise Failure("Wrong CAB/DLL or checksum mismatch; nothing sent to USB")
    module = data[MODULE_OFFSET:MODULE_OFFSET + session.pins.MODULE_LEN]
    if hashlib.sha256(module).hexdigest() != session.pins.MODULE_SHA256:
        raise Failure("Official DLL module checksum mismatch")
    return module, template.build_from_dll(data)

class BulkUSB(USB):
    def __init__(self):
        super().__init__()
        lib = C.CDLL(library_path())
        self.interrupt_transfer = lib.libusb_interrupt_transfer
        self.interrupt_transfer.argtypes = self.bulk_transfer.argtypes
        self.interrupt_transfer.restype = C.c_int

@contextmanager
def connection(usb):
    ctx, entries, handle = P(), C.POINTER(P)(), P()
    usb.checked(usb.init(C.byref(ctx)), "libusb init")
    try:
        count = usb.checked(usb.get_device_list(ctx, C.byref(entries)), "list devices")
        try:
            dev = find_target(usb, entries, count)
            usb.checked(usb.open(dev, C.byref(handle)), "open 06cb:0078")
        finally:
            usb.free_device_list(entries, 1)
        try:
            desc = usb.usb_read(handle, "device descriptor")
            if (desc[:2] != b"\x12\x01" or desc[4:8] != b"\xff\x10\xff\x08"
                    or struct.unpack_from("<HHH", desc, 8) != (VID, PID, REV)):
                raise Failure("Unexpected live USB descriptor; stopped")
            if usb.usb_read(handle, "active configuration") != b"\x01":
                raise Failure("USB configuration is not 1; did not change it")
            buf = (U8 * len(EXPECTED_CONFIGURATION))()
            n = usb.checked(usb.control_transfer(handle, 0x80, 6, 0x0200, 0, buf,
                                                 len(buf), 1000), "read configuration descriptor")
            if n != len(buf) or bytes(buf) != EXPECTED_CONFIGURATION:
                raise Failure("Configuration descriptor does not match the confirmed endpoint layout")
            usb.checked(usb.claim_interface(handle, INTERFACE), "claim interface 0")
            try:
                yield handle
            finally:
                usb.checked(usb.release_interface(handle, INTERFACE), "release interface 0")
        finally:
            usb.close(handle)
    finally:
        usb.exit(ctx)

class Transport:
    def __init__(self, usb, handle, guard=session.check_command):
        self.usb, self.handle, self.guard = usb, handle, guard
        self.writes = 0

    @staticmethod
    def handle_error(rc, stage):
        if rc == -7:  # LIBUSB_ERROR_TIMEOUT
            raise session.TransferTimeout(f"{stage}: timeout")
        if rc < 0:
            errno = session.ENODEV if rc == -4 else None  # LIBUSB_ERROR_NO_DEVICE
            raise session.DeviceError(f"{stage}: libusb {rc}", errno)

    def send(self, data, state):
        self.guard(data, state)
        if data[0] == session.OP_MODULE:
            state.module_sent = True
        elif data[0] == session.OP_PROGRAM:
            # Even an incomplete transfer may start a program; clean up on exit.
            state.armed = True
        tx = (U8 * len(data)).from_buffer_copy(data)
        n = C.c_int()
        self.writes += 1
        rc = self.usb.bulk_transfer(self.handle, 0x01, tx, len(tx), C.byref(n), session.TIMEOUT_MS)
        self.handle_error(rc, f"OUT opcode 0x{data[0]:02x}")
        if n.value != len(tx):
            raise Failure(f"Short OUT transfer: {n.value}/{len(tx)}")

    def read(self, ep, size, timeout_ms):
        if ep not in (0x81, 0x82, EP_INT) or not 1 <= size <= 16384 or not 1 <= timeout_ms <= 20000:
            raise Failure("Read parameters outside device-specific bounds")
        fn = self.usb.interrupt_transfer if ep == EP_INT else self.usb.bulk_transfer
        rx, n = (U8 * size)(), C.c_int()
        rc = fn(self.handle, ep, rx, size, C.byref(n), timeout_ms)
        self.handle_error(rc, f"IN endpoint 0x{ep:02x}")
        if not 0 <= n.value <= size:
            raise Failure("Impossible transfer length")
        return bytes(rx[:n.value])

def require_reply(reply, label, allowed=(0,)):
    status = parsers.status_word(reply)
    if status not in allowed:
        detail = "missing" if status is None else f"0x{status:04x}"
        raise Failure(f"{label}: {detail}")
    return status

class IdentifyGuard:
    """Allow only the current unit's exact validated program and fixed controls."""
    def __init__(self, program):
        ok, why = template.program_matches_template(program)
        if not ok:
            raise Failure(f"Calibration program invalid: {why}")
        self.program = program

    def __call__(self, data, state):
        if data == self.program and not state.armed:
            return
        if state.armed and data in (IMAGE_QUERY, b"\x04", b"\x52"):
            return
        raise session.UnsafeCommand("Transfer refused by the one-frame command allowlist")

class Calibration(session.CalibrationSequence):
    def read_identity(self):
        result = super().read_identity()
        if self.state.rom_u1 not in (0, 0x0e):
            raise Failure("Unexpected RAM module version; stopped before module/program writes")
        return result

    def recheck_rom_info(self):
        version = super().recheck_rom_info()
        if version != 0x0e:
            raise Failure("Sensor did not confirm expected RAM module; stopped before capture")
        return version

def wait_interrupt(t, timeout_s=20, clock=time.monotonic):
    deadline = clock() + timeout_s
    finger = False
    while True:
        left = int(1000 * (deadline - clock()))
        if left <= 0:
            raise Failure("Timed out waiting for a finger and image-ready event")
        try:
            data = t.read(EP_INT, 8, min(left, 1000))
        except session.TransferTimeout:
            continue
        if len(data) != 5:
            continue
        evt = parsers.classify_interrupt(data)
        if evt.action == "fail":
            raise Failure(f"Sensor capture failed: interrupt event {evt.code}")
        if evt.action == "finger":
            finger = True
        if finger and evt.action == "ready":
            return

def one_frame(t, program, notify=print, wait=wait_interrupt, on_frame=None):
    state = session.SessionState()
    gone = False
    try:
        t.send(program, state)
        require_reply(t.read(0x81, 4096, 3000), "Capture program")
        notify("现在请轻触读头一次，直到终端提示结果。")
        wait(t)
        t.send(IMAGE_QUERY, state)
        reply = parsers.parse_image_reply(t.read(0x81, 16384, 3000))
        # The upstream parser verifies status, error, packet length and
        # header x*y == 8064. Do not assume the header's axis ordering.
        wire_dims = (reply.header.get("x"), reply.header.get("y"))
        if reply.kind != parsers.KIND_IMAGE or len(reply.pixels or b"") != 8064:
            raise Failure(f"Image not accepted: {reply.kind}; status={reply.status}; error={reply.error}; "
                          f"header={wire_dims[0]} x {wire_dims[1]}; bytes={len(reply.pixels or b'')}")
    except session.DeviceError as exc:
        gone = exc.errno == session.ENODEV
        raise
    finally:
        if state.armed and not gone:
            errors = []
            for command in (b"\x04", b"\x52"):
                try:
                    t.send(command, state)
                    require_reply(t.read(0x81, 1024, 3000), "Capture cleanup", session.STOP_OK)
                except (Failure, session.TransferTimeout, session.DeviceError, session.UnsafeCommand) as exc:
                    errors.append(str(exc))
                    if getattr(exc, "errno", None) == session.ENODEV:
                        break
            if errors:
                raise Failure("Capture cleanup did not complete: " + "; ".join(errors))
    if on_frame is not None:
        on_frame(wire_dims, reply.pixels)
    return wire_dims

@contextmanager
def calibrated_session(usb, module, tmpl):
    with connection(usb) as h:
        wire = Transport(usb, h)
        cal = Calibration(wire, template=tmpl, module=module, say=lambda s: print(s, flush=True))
        try:
            result = cal.calibrate()
        except session.DeviceError as exc:
            cal.device_gone = exc.errno == session.ENODEV
            raise
        finally:
            cal.cleanup()
        if result.bf is None or not calib_model.bf_sanity(result.bf)[0]:
            raise Failure("Blank calibration failed. Lift your finger; nothing saved.")
        program = calibration.assemble_cmd02(tmpl, result.chunks())
        yield Transport(usb, h, IdentifyGuard(program)), program

def capture(usb, module, tmpl):
    with calibrated_session(usb, module, tmpl) as (wire, program):
        dims = one_frame(wire, program, notify=lambda s: print(s, flush=True))
    print(f"PASS: sensor returned 8064 pixels; header={dims[0]} x {dims[1]}; pixels were not saved.")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--vendor", type=Path, required=True, help="Pinned original Microsoft CAB or extracted DLL")
    ap.add_argument("--capture-once", action="store_true", help="Confirm one volatile calibration and one in-memory image")
    args = ap.parse_args()
    try:
        module, tmpl = prep_payloads(args.vendor)
        print("Official driver SHA-256, firmware module and template checks: OK")
        if args.capture_once:
            if platform.system() != "Darwin":
                raise Failure("Live capture mode is intended only for macOS")
            print("先不要碰读头。校准结束后才会提示触摸。", flush=True)
            capture(BulkUSB(), module, tmpl)
        else:
            print("Offline check only: did not open USB.")
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return 130
    except (Failure, OSError, subprocess.SubprocessError, session.StepFailed, session.TransferTimeout,
            session.DeviceError, session.UnsafeCommand, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
