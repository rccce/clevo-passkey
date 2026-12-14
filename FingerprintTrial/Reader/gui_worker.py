#!/usr/bin/env python3
"""Private pipe worker for the independent app. No network or system authorization."""
import contextlib
import json
import os
from pathlib import Path
import signal
import sys

CHANNEL = sys.stdout
BASE = Path(__file__).resolve().parent

def out(kind, message):
    print(json.dumps({'kind': kind, 'message': message}, ensure_ascii=False), file=CHANNEL, flush=True)

def receive():
    if sys.stdin.buffer.readline(4) != b'go\n':
        raise KeyboardInterrupt

def phrase_from_pipe():
    raw = sys.stdin.buffer.readline(8193)
    if not raw.endswith(b'\n') or len(raw) > 8192:
        raise ValueError('没有收到有效的模板口令。')
    value = json.loads(raw)
    if type(value) is not str or not 1 <= len(value.encode()) <= 1024 or not value.strip():
        raise ValueError('模板口令格式不正确。')
    return value

def cancelled(*_):
    raise KeyboardInterrupt

def main(mode, base=BASE):
    if sys.platform != 'darwin' or os.getuid() == 0 or mode not in {'enroll','verify'}:
        raise RuntimeError('请从 macOS 图形应用以普通用户运行。')
    out('status', '正在加载读头组件…')
    import local0078 as local
    import template_vault as vault
    from fingerprint_profile import Profile, REFERENCE_COUNT, choose_threshold, decode, encode
    from matcher import score_pair as sigfm
    sigfm.geometry()
    try:
        sigfm.extract(bytes(8064))
    except sigfm.LowQuality:
        pass
    else:
        raise RuntimeError('匹配器接收了空白图像，已停止。')
    path = Path.home() / 'Library/Application Support/ClevoFingerprintTrial/fingerprint.c78'
    if os.path.lexists(path) and mode == 'enroll':
        raise RuntimeError('已有这一版的加密模板，未覆盖。')
    if not os.path.lexists(path) and mode == 'verify':
        raise RuntimeError('没有模板。请先录入。')
    phrase = phrase_from_pipe()
    if mode == 'enroll' and len(phrase) < 12:
        raise ValueError('新模板口令至少 12 个字符。')
    profile = None
    if mode == 'verify':
        profile = decode(vault.read(path, phrase))
        phrase = None
    out('status', '正在核验原厂驱动文件…')
    module, tmpl = local.prep_payloads(base / 'vendor.cab')
    out('status', '正在校准。先不要碰读头。')
    with local.calibrated_session(local.BulkUSB(), module, tmpl) as (wire, program):
        used = set()
        def sample(label, count):
            def ask(message):
                out('ready', message.replace('再按回车', '再点「准备好了」'))
                receive()
            def say(message):
                out('status', message.replace('终端提示结果', '窗口提示结果'))
            return tuple(local.capture_features(wire, program, f'{label}（{i + 1}/{count}）',
                                               used, ask=ask, say=say) for i in range(count))
        if profile is not None:
            probe, = sample('用你要测试的手指轻触', 1)
        else:
            reference = sample('录入参考食指', REFERENCE_COUNT)
            same = sample('用同一根食指做对照', 2)
            other = sample('改用另一根手指做对照', 2)
    if profile is not None:
        ok = local.best_score(profile.reference, probe) >= profile.threshold
        out('match' if ok else 'noMatch', '指纹匹配。' if ok else '指纹没匹配，未打开试用便笺。')
    else:
        threshold = choose_threshold(tuple(local.best_score(reference, x) for x in same),
                                     tuple(local.best_score(reference, x) for x in other))
        vault.write_new(path, encode(Profile(threshold, reference)), phrase)
        out('enrolled', '已录入。只保存了加密指纹特征；未保存原图。')

if __name__ == '__main__':
    signal.signal(signal.SIGTERM, cancelled)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            main(sys.argv[1])
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as exc:
        name = type(exc).__name__
        message = {
            'InvalidVault': '模板口令不对，或模板已损坏。',
            'UnsafePath': '模板路径或权限不安全。',
            'FileNotFoundError': '找不到驱动文件或本地组件，请重新运行安装脚本。',
            'TransferTimeout': '读头等待超时。请抬起手指再试。',
            'LowQuality': '未取得足够清晰的指纹特征。',
            'StorageError': '未能安全保存加密模板。',
        }.get(name)
        if message is None and name in {'Failure','ValueError'}:
            message = str(exc)
        out('error', message or ('读头测试未完成：' + name))
        sys.exit(1)
