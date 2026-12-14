#!/usr/bin/env python3
"""Read-only biometric diagnostics. Never evaluates any authorization."""
import argparse
import getpass
import os
from pathlib import Path
import sys
import warnings

RUNTIME = Path.home() / "Library/Application Support/ClevoFingerprintTrial/Reader-v2"


class ImageGuard(set):
    repeats = 0

    def __contains__(self, digest):
        hit = super().__contains__(digest)
        self.repeats += int(hit)
        return hit


def check_controls(capture, score, threshold, report=print):
    """One run, shared set of seen image digests, no persistent samples."""
    used = ImageGuard()
    results = []
    for label in ("录入食指", "未录入手指 A", "未录入手指 B", "录入食指"):
        before = used.repeats
        sample = capture(label, used)
        scores = tuple(score(sample))
        result = max(scores) >= threshold
        report(f"{label}：最高分={max(scores)}，达阈值的参考数={sum(x >= threshold for x in scores)}"
               f"/{len(scores)}，重复帧={used.repeats - before}，判定={'匹配' if result else '拒绝'}",
               flush=True)
        results.append(result)
    return tuple(results)


def compare_sources(capture, compare, reference, threshold, report=print):
    used = ImageGuard()
    probes = []
    old_scores = []
    for i in range(3):
        before = used.repeats
        sample = capture(f"同一根录入食指（{i + 1}/3）", used)
        probes.append(sample)
        scores = [compare(r, sample) for r in reference]
        old_scores.append(max(scores))
        report(f"旧模板 vs 新样本 {i + 1}：最高分={old_scores[-1]}，特征点={len(sample[0])}，"
               f"达旧阈值={sum(x >= threshold for x in scores)}/{len(scores)}，"
               f"重复帧={used.repeats - before}。", flush=True)
    pairs = []
    for i, j in ((0, 1), (0, 2), (1, 2)):
        forward = compare(probes[i], probes[j])
        reverse = compare(probes[j], probes[i])
        pairs.append((forward, reverse))
        report(f"新样本 {i + 1} vs {j + 1}：正向={forward}，反向={reverse}。", flush=True)
    return old_scores, pairs


def selftest():
    scores = iter(((200, 150, 5), (115, 0, 3), (0, 10, 0), (170, 5, 8)))
    seen = []

    def capture(label, used):
        if seen:
            assert used is seen[0]
        seen.append(used)
        used.add(len(seen))
        return label

    assert check_controls(capture, lambda _: next(scores), 105) == (True, True, False, True)
    assert len(seen[0]) == 4
    fresh = iter((("a",), ("b",), ("c",)))
    old, pairs = compare_sources(lambda *_: next(fresh),
                                 lambda x, y: 3 if x == ("old",) else (10 if x < y else 20),
                                 [("old",)], 105, report=lambda *_, **__: None)
    assert old == [3, 3, 3] and pairs == [(10, 20)] * 3
    print("DIAGNOSTIC_SELF_TEST: PASS (synthetic data only)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--same-finger", action="store_true", help="Compare three new scans against each other and the existing template")
    p.add_argument("--summary", type=Path, help="Save only threshold, scores and repeat counts")
    args = p.parse_args()
    if args.self_test:
        return selftest()
    if sys.platform != "darwin" or os.getuid() == 0 or not sys.stdin.isatty():
        p.error("请在本机终端以普通用户运行。")
    sys.path.insert(0, str(RUNTIME))
    import local0078 as local
    import template_vault as vault
    from fingerprint_profile import decode

    local.preflight()
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        phrase = getpass.getpass("现有指纹模板口令（只在本机输入）：")
    profile = decode(vault.read(RUNTIME.parent / "fingerprint.c78", phrase))
    phrase = None
    module, template = local.prep_payloads(RUNTIME / "vendor.cab")
    summary = []

    def report(line, **kwargs):
        summary.append(line)
        print(line, **kwargs)

    report(f"本轮只看分数，阈值={profile.threshold}；不会授权或保存图像、特征。", flush=True)
    try:
        with local.calibrated_session(local.BulkUSB(), module, template) as (wire, program):
            from matcher.score_pair import score_features
            def capture(label, used):
                return local.capture_features(wire, program, label, used,
                                              say=lambda line: print(line, flush=True))
            if args.same_finger:
                compare_sources(capture, score_features, profile.reference, profile.threshold, report=report)
            else:
                check_controls(capture, lambda sample: (score_features(r, sample) for r in profile.reference),
                               profile.threshold, report=report)
        report("DIAGNOSTIC_DONE: no authorization requested; no template changed.", flush=True)
    finally:
        if args.summary:
            fd = os.open(args.summary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write("\n".join(summary) + "\n")



if __name__ == "__main__":
    main()
