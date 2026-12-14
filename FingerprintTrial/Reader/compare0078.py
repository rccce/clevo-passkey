#!/usr/bin/env python3
"""Diagnostic same/different-finger sample scores only. No authentication."""
import argparse
from dataclasses import dataclass
from pathlib import Path
import platform
import re
import subprocess
import sys

from capture0078 import (BulkUSB, Failure, EP_INT, calibrated_session, one_frame,
                         prep_payloads, session)

SENSOR_DIMS = (56, 144)
N_PIXELS = 8064

class LowQuality(Failure):
    pass
MATCHER = Path(__file__).resolve().parent / "matcher" / "sigfm-pair"

@dataclass(frozen=True, repr=False)
class Samples:
    reference: tuple[bytes, ...]
    same: tuple[bytes, ...]
    different: tuple[bytes, ...]

def drain_pending_interrupts(t):
    """Discard at most eight pending events from previous captures, not a USB reset."""
    for _ in range(8):
        try:
            frame = t.read(EP_INT, 8, 30)
        except session.TransferTimeout:
            return
        if not frame:
            return
    raise Failure("读头还有未读的触摸事件；请移开手指后再试")

def get_samples(wire, program, ask=input, tell=print, grab=one_frame, quality=None):
    groups = (
        ("用食指作为参考", 3),
        ("再用同一根食指做对照", 2),
        ("改用另一根手指做对照", 2),
    )
    results = []
    used_frames = set()
    for label, n in groups:
        group = []
        for j in range(1, n + 1):
            for attempt in range(3):
                try:
                    ask(f"{label}（{j}/{n}）。先完全抬起手指，再按回车。")
                except EOFError as exc:
                    raise Failure("需要在交互式终端运行，未继续采集") from exc
                drain_pending_interrupts(wire)
                frame = []
                def keep(dims, pixels):
                    if dims != SENSOR_DIMS or len(pixels or b"") != N_PIXELS:
                        raise Failure(f"收到未验证的图像形状：{dims}")
                    frame.append(pixels)
                grab(wire, program, notify=tell, on_frame=keep)
                if len(frame) != 1:
                    raise Failure("没有得到一帧完整图像")
                try:
                    if frame[0] in used_frames:
                        raise LowQuality("收到完全相同的图像")
                    if quality is not None:
                        quality(frame[0])
                except LowQuality as exc:
                    if attempt == 2:
                        raise Failure(f"{exc}；同一位置连续三次不合格。") from exc
                    tell(f"{exc}，这帧不计入；请完全抬起手指后重试。")
                    continue
                used_frames.add(frame[0])
                group.append(frame[0])
                break
        results.append(tuple(group))
    return Samples(*results)

def validated_score(text):
    if re.fullmatch(r"(0|[1-9][0-9]{0,9})\n?", text) is None or int(text) > 118572300:
        raise Failure("匹配程序返回了无法解析的分数")
    return int(text)

def scorer(a, b, executable=MATCHER):
    if len(a) != N_PIXELS or len(b) != N_PIXELS:
        raise Failure("匹配只接受两张 56 × 144 灰度图")
    result = subprocess.run([str(executable)], input=a+b, capture_output=True,
                            timeout=30, check=False)
    if result.returncode == 3:
        raise LowQuality("图像中的有效指纹特征太少")
    if result.returncode != 0:
        raise Failure(f"本地匹配程序退出码 {result.returncode}；未打印图像或原始输出")
    try:
        return validated_score(result.stdout.decode("ascii"))
    except UnicodeError as exc:
        raise Failure("本地匹配程序输出不可读") from exc

def compare(samples, score=scorer):
    refs = samples.reference
    if not refs or not samples.same or not samples.different:
        raise Failure("需要参考、同指和异指三组样本")
    return tuple(tuple(max(score(r, p) for r in refs) for p in group)
                 for group in (samples.same, samples.different))

def report(same, diff, tell=print):
    tell(f"同指分数：{', '.join(map(str, same))}")
    tell(f"异指分数：{', '.join(map(str, diff))}")
    tell("本轮样本分数分开了。" if min(same) > max(diff) else "本轮样本未分开，不能据此设解锁阈值。")
    tell("这只是本机的小样本测试，不是认证结果。图像和模板未写文件。")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--vendor", type=Path, required=True)
    args = ap.parse_args()
    if not sys.stdin.isatty():
        print("请在交互式终端运行测试。", file=sys.stderr)
        return 1
    if platform.system() != "Darwin":
        print("实机对照测试只用于 macOS。", file=sys.stderr)
        return 1
    try:
        if not MATCHER.is_file():
            raise Failure("匹配器还没有编译，请先按 README 的步骤编译；读头未打开。")
        # Score a blank pair as a smoke check before asking to touch the reader.
        try:
            scorer(bytes(N_PIXELS), bytes(N_PIXELS))
        except LowQuality:
            pass
        else:
            raise Failure("匹配器空白帧未被拒绝，读头未打开。")
        module, tmpl = prep_payloads(args.vendor)
        print("图像只用于本机内存中的同指／异指比较。先不要碰读头。", flush=True)
        with calibrated_session(BulkUSB(), module, tmpl) as (wire, program):
            samples = get_samples(wire, program, tell=lambda s: print(s, flush=True),
                                  quality=lambda frame: scorer(frame, frame))
        same, diff = compare(samples)
        del samples
        report(same, diff)
    except KeyboardInterrupt:
        return 130
    except (Failure, OSError, subprocess.SubprocessError, session.StepFailed, session.TransferTimeout,
            session.DeviceError, session.UnsafeCommand, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
