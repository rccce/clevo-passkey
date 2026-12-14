#!/usr/bin/env python3
"""Compare fixed in-memory references after reopening the built-in reader."""
import argparse
import time
from contextlib import contextmanager, ExitStack, nullcontext
import getpass
import os
from pathlib import Path
import sys
import warnings

RUNTIME = Path.home() / "Library/Application Support/ClevoFingerprintTrial/Reader-v2"


EMPTY_CAPTURE = ("Image not accepted: capture_error; status=7; error=2147483650; "
                 "header=0 x 0; bytes=0")
BLANK_CALIBRATION = "Blank calibration failed. Lift your finger; nothing saved."


def retry_empty_capture(capture, failure_type, report):
    for attempt in range(3):
        try:
            return capture()
        except failure_type as exc:
            # one_frame emits this exact error only when there was no usable
            # frame and its cleanup did not raise. A cleanup failure is fatal.
            if str(exc) != EMPTY_CAPTURE or attempt >= 2:
                raise
            report(f"本次读头没有返回图像。完全抬手后，只重试这一次采样（补试 {attempt + 1}/2）。")


@contextmanager
def retry_blank_session(create, failure_type, pause):
    with ExitStack() as stack:
        try:
            reader = stack.enter_context(create())
        except failure_type as exc:
            if str(exc) != BLANK_CALIBRATION:
                raise
            pause()
            reader = stack.enter_context(create())
        yield reader


def compare_trials(session, capture, score, old, image_guard, report, between=lambda: None):
    with session() as reader:
        fresh = tuple(capture(reader, f"录入的食指：临时参考 {i}/3", image_guard)
                      for i in range(1, 4))
    report("第一阶段完成，请把手完全移开。")
    between()
    positives, negatives = [], []
    with session() as reader:
        probes = (
            ("同指 1", "录入的食指：独立对照 1/2", positives),
            ("异指 A", "第一根未录入的手指", negatives),
            ("同指 2", "录入的食指：独立对照 2/2", positives),
            ("异指 B", "另一根未录入的手指", negatives),
        )
        for label, prompt, group in probes:
            before = image_guard.repeats
            sample = capture(reader, prompt, image_guard)
            new_scores = tuple(score(x, sample) for x in fresh)
            old_scores = tuple(score(x, sample) for x in old)
            group.append((max(old_scores), max(new_scores)))
            report(f"{label}：旧参考最高分={max(old_scores)}，临时参考最高分={max(new_scores)}，"
                   f"临时参考各分={','.join(map(str, new_scores))}，重复帧={image_guard.repeats-before}。")
    old_gap = min(x[0] for x in positives) - max(x[0] for x in negatives)
    new_gap = min(x[1] for x in positives) - max(x[1] for x in negatives)
    report(f"同指最低分减异指最高分：旧参考={old_gap}，临时参考={new_gap}。仅本轮样本，不是认证。")
    return old_gap, new_gap


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        from types import SimpleNamespace
        inputs = iter(("ref1", "ref2", "ref3", "same", "off", "same", "off"))
        messages = []
        sessions = []
        def session():
            sessions.append(object())
            return nullcontext(sessions[-1])
        def capture(reader, label, image_guard):
            assert reader is sessions[-1]
            return next(inputs)
        result = compare_trials(
            session, capture,
            lambda ref, probe: (3 if ref == "old" else 100) if probe == "same" else 4,
            ("old",), SimpleNamespace(repeats=0), messages.append,
        )
        assert result == (-1, 96) and len(messages) == 6 and len(sessions) == 2
        values = iter((ValueError(EMPTY_CAPTURE), "sample"))
        def transient():
            value = next(values)
            if isinstance(value, Exception):
                raise value
            return value
        retry_log = []
        assert retry_empty_capture(transient, ValueError, retry_log.append) == "sample" and len(retry_log) == 1
        def fatal():
            raise ValueError("Capture cleanup did not complete")
        try:
            retry_empty_capture(fatal, ValueError, retry_log.append)
        except ValueError as exc:
            assert str(exc) == "Capture cleanup did not complete" and len(retry_log) == 1
        else:
            raise AssertionError("cleanup failure must stay fatal")
        calls = []
        @contextmanager
        def blank_then_ok():
            calls.append("attempt")
            if len(calls) == 1:
                raise ValueError(BLANK_CALIBRATION)
            yield "reader"
        with retry_blank_session(blank_then_ok, ValueError, lambda: calls.append("pause")) as reader:
            assert reader == "reader"
        assert calls == ["attempt", "pause", "attempt"]
        print("TEMPORARY_REFERENCE_SELF_TEST: PASS")
        return
    if sys.platform != "darwin" or os.getuid() == 0 or not sys.stdin.isatty():
        parser.error("请在本机终端以普通用户运行。")
    sys.path.insert(0, str(RUNTIME))
    import local0078 as local
    import template_vault as vault
    from fingerprint_profile import decode
    from matcher.score_pair import score_features

    class ImageGuard(set):
        repeats = 0
        def __contains__(self, digest):
            hit = super().__contains__(digest)
            self.repeats += int(hit)
            return hit

    summary = []
    def report(line):
        summary.append(line)
        print(line, flush=True)

    try:
        local.preflight()
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            phrase = getpass.getpass("现有指纹模板口令（只在本机输入）：")
        profile = decode(vault.read(RUNTIME.parent / "fingerprint.c78", phrase))
        phrase = None
        module, tpl = local.prep_payloads(RUNTIME / "vendor.cab")
        report("第一阶段：同一根录入食指轻触三次。先拿开手指，等校准结束。")
        def pause_after_calibration_failure():
            report("空载校准失败。请完全移开手指，按回车补试一次校准；已取的样本继续留在内存。")
            if input():
                raise KeyboardInterrupt
            time.sleep(2)
        def session():
            return retry_blank_session(lambda: local.calibrated_session(local.BulkUSB(), module, tpl),
                                       local.Failure, pause_after_calibration_failure)
        def capture(reader, label, guard):
            return retry_empty_capture(
                lambda: local.capture_features(*reader, label, guard,
                                               say=lambda line: print(line, flush=True)),
                local.Failure, report,
            )
        def between():
            if input("手指完全离开后按回车，第二次校准时不要碰读头："):
                raise KeyboardInterrupt
            time.sleep(2)
            report("正在重新打开并校准读头。")
        compare_trials(session, capture, score_features, profile.reference, ImageGuard(), report, between)
        report("COMPARE_DONE：只保存本轮分数，无图像、特征或模板写入，未请求授权。")
    except (Exception, KeyboardInterrupt) as exc:
        # The known Hardware Failure messages contain protocol diagnostics, not templates.
        reason = str(exc)[:240] if type(exc).__name__ == "Failure" else ""
        report("COMPARE_STOP：" + type(exc).__name__ + ("：" + reason if reason else ""))
        raise SystemExit(1)
    finally:
        if args.summary:
            fd = os.open(args.summary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as output:
                output.write("\n".join(summary) + "\n")


if __name__ == "__main__":
    main()
