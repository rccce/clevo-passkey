#!/usr/bin/env python3
"""Clevo 0078 local comparison tool. Not a login or authenticator."""
import argparse
from getpass import getpass, GetPassWarning
from pathlib import Path
import os
import platform
import subprocess
import sys
import warnings

from capture0078 import BulkUSB, Failure, calibrated_session, one_frame, prep_payloads, session
from compare0078 import SENSOR_DIMS, drain_pending_interrupts

DEFAULT_VENDOR = Path.home() / "Downloads" / "clevo-0078-vendor.cab"

def vault_path():
    return Path.home() / "Library" / "Application Support" / "Clevo0078" / "fingerprint.c78"

def capture_features(wire, program, label, used, *, ask=input, say=print, grab=one_frame,
                     extract=None):
    from matcher import score_pair as sigfm
    from fingerprint_profile import checked_arrays
    extract = extract or sigfm.extract
    for _ in range(3):
        try:
            ask(f"{label}。先抬起手指，再按回车。")
        except EOFError as exc:
            raise Failure("终端已关闭，未继续采样") from exc
        drain_pending_interrupts(wire)
        features = []
        try:
            def on_frame(dims, image):
                # Callback runs only after successful capture cleanup. Raw image is
                # never returned by this function or included in file serialization.
                if dims != SENSOR_DIMS or len(image or b"") != 8064:
                    raise Failure(f"收到未验证的图像尺寸：{dims}")
                import hashlib
                stamp = hashlib.sha256(image).digest()
                if stamp in used:
                    raise sigfm.LowQuality()
                features.append(checked_arrays(*extract(image)))
                used.add(stamp)
            grab(wire, program, notify=say, on_frame=on_frame)
        except sigfm.LowQuality:
            say("这次特征太少或图像重复，不计入。请完全抬起后重试。")
            continue
        if len(features) != 1:
            raise Failure("没有拿到可用的指纹特征")
        return features[0]
    raise Failure("连续三次未取得可用特征，没保存新模板。")

def best_score(reference, probe, matcher=None):
    from matcher import score_pair as sigfm
    return max((matcher or sigfm.score_features)(r, probe) for r in reference)

def preflight():
    if platform.system() != "Darwin" or not sys.stdin.isatty():
        raise Failure("请在 macOS 的交互式终端运行。")
    from matcher import score_pair as sigfm
    sigfm.geometry()  # fail before asking for secrets or touching the reader
    try:
        sigfm.extract(bytes(8064))
    except sigfm.LowQuality:
        return
    raise Failure("匹配器不应接受空白图像，未打开读头。")

def password(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        try:
            return getpass(prompt)
        except (GetPassWarning, EOFError) as exc:
            raise Failure("终端不能安全输入口令。口令未保存。") from exc

def enroll(args, vault, path):
    from fingerprint_profile import Profile, REFERENCE_COUNT, choose_threshold, encode
    if os.path.lexists(path):
        raise Failure("已经有本地模板，工具不会覆盖。要重录，请先明确删除旧模板。")
    preflight()
    module, tmpl = prep_payloads(args.vendor)
    print("为本地模板设置单独的口令，别用 Mac 登录密码或账户主密码。", flush=True)
    phrase = password("新模板口令：")
    if len(phrase) < 12:
        raise Failure("至少 12 个字符，建议用多词长口令。")
    if phrase != password("再输一次："):
        raise Failure("两次口令不同，未打开读头。")
    print("校准期间别按读头。参考和同指对照请用同一根食指，异指对照用另一根。", flush=True)
    with calibrated_session(BulkUSB(), module, tmpl) as (wire, program):
        used = set()
        def sample(group, n):
            return tuple(capture_features(wire, program, f"{group}（{i+1}/{n}）",
                                          used, say=lambda s: print(s, flush=True))
                         for i in range(n))
        reference = sample("录入参考食指", REFERENCE_COUNT)
        same = sample("同一根食指做对照", 2)
        different = sample("换另一根手指做对照", 2)
    same_scores = tuple(best_score(reference, x) for x in same)
    other_scores = tuple(best_score(reference, x) for x in different)
    print(f"同指分数：{', '.join(map(str, same_scores))}；异指分数：{', '.join(map(str, other_scores))}")
    threshold = choose_threshold(same_scores, other_scores)
    vault.write_new(path, encode(Profile(threshold, reference)), phrase)
    print("已保存加密指纹特征，没有保存原图。以后运行 verify 可做本地比对。")

def verify(args, vault, path):
    from fingerprint_profile import decode
    if not os.path.lexists(path):
        raise Failure("尚无本地模板，先运行 enroll。")
    preflight()
    data = vault.read(path, password("模板口令："))
    profile = decode(data)
    module, tmpl = prep_payloads(args.vendor)
    print("先不要碰读头，等校准完成。", flush=True)
    with calibrated_session(BulkUSB(), module, tmpl) as (wire, program):
        used, features = set(), []
        for i in range(args.samples):
            features.append(capture_features(wire, program, f"比对样本（{i+1}/{args.samples}）",
                                             used, say=lambda s:print(s, flush=True)))
    matches = [best_score(profile.reference, x) for x in features]
    for i, score in enumerate(matches, 1):
        label = "符合本地参考" if score >= profile.threshold else "未达到本地参考阈值"
        print(f"样本 {i}：{label}；SIGFM 分数 {score}")
    print("这是本机实验比对，不是身份认证；没有保存本次图像或特征。")

def delete_template(vault, path):
    if not sys.stdin.isatty():
        raise Failure("删除必须在交互式终端确认。")
    if not os.path.lexists(path):
        print("未找到本地模板，无需删除。")
        return
    if input("删除本机加密模板？输入 DELETE 确认：") != "DELETE":
        print("未删除。")
        return
    if vault.delete(path):
        print("已删除当前模板文件。系统备份里若保留了旧副本，不会同步删除。")
    else:
        print("模板文件已不存在。")

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="cmd", required=True)
    for command, helptext in (("enroll", "录入并加密保存特征"), ("verify", "解密并对照一次新采样")):
        q = subs.add_parser(command, help=helptext)
        q.add_argument("--vendor", type=Path, default=DEFAULT_VENDOR)
        if command == "verify":
            q.add_argument("--samples", type=int, choices=(1,2,3), default=1)
    subs.add_parser("status", help="查看是否已有本机模板")
    subs.add_parser("delete", help="交互确认后删除本机模板")
    args = p.parse_args(argv)
    path = vault_path()
    if args.cmd == "status":
        print("本机模板文件存在。" if os.path.lexists(path) else "本机尚无模板。")
        return 0
    try:
        import template_vault as vault
        try:
            if args.cmd == "delete":
                delete_template(vault, path)
            else:
                (enroll if args.cmd == "enroll" else verify)(args, vault, path)
        except vault.InvalidVault:
            print("模板口令不对，或模板文件损坏。原文件没改动。", file=sys.stderr)
            return 1
        except vault.UnsafePath:
            print("模板文件或目录权限不安全，工具未继续。", file=sys.stderr)
            return 1
        except vault.VaultError as exc:
            print(str(exc), file=sys.stderr)
            return 1
    except KeyboardInterrupt:
        print("已取消。", file=sys.stderr)
        return 130
    except (Failure, OSError, subprocess.SubprocessError, session.StepFailed, session.TransferTimeout,
            session.DeviceError, session.UnsafeCommand, ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
