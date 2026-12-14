"""Read existing enrollment for one non-security local action; never enroll."""
import contextlib
import json
import os
from pathlib import Path
import signal
import sys

CHANNEL = sys.stdout

def send(kind, message):
    print(json.dumps({"kind":kind,"message":message}, ensure_ascii=False), flush=True, file=CHANNEL)

def verify(runtime):
    if sys.platform != "darwin" or os.getuid() == 0:
        raise RuntimeError("普通 macOS 会话才可运行。")
    sys.path.insert(0, str(runtime))
    import gui_worker
    import local0078 as local
    import template_vault as vault
    from fingerprint_profile import decode
    from consensus import compare
    from matcher import score_pair

    score_pair.geometry()
    if len(sys.argv) > 2 and sys.argv[2] == "--probe":
        send("status", "依赖就绪；未打开读头或模板。")
        return
    path = runtime.parent / "fingerprint.c78"
    if not path.is_file() or path.is_symlink():
        raise FileNotFoundError("已有模板不可用。")
    phrase = gui_worker.phrase_from_pipe()
    profile = decode(vault.read(path, phrase))
    phrase = None
    send("status", "正在核验原厂组件并校准，先不要碰读头。")
    module, template = local.prep_payloads(runtime / "vendor.cab")
    def ask(message):
        send("ready", message.replace("再按回车", "再点「准备好了」"))
        gui_worker.receive()
    with local.calibrated_session(local.BulkUSB(), module, template) as (wire, program):
        probe = local.capture_features(wire, program, "轻触已录入的手指", set(),
                                       ask=ask, say=lambda message: send("status", message))
    decision = compare(profile.reference, probe, profile.threshold)
    send("match" if decision.matches else "noMatch",
         f"{'匹配' if decision.matches else '未匹配'}：{decision.supporting_references} 份参考双向达标。")


def interrupted(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        with contextlib.redirect_stdout(sys.stderr):
            verify(Path(sys.argv[1]))
    except KeyboardInterrupt:
        raise SystemExit(130)
    except Exception as exc:
        detail = {
            "InvalidVault":"模板口令不对，或本机模板已损坏。",
            "FileNotFoundError":"没有找到原有模板或读头组件。",
            "LowQuality":"没有取得清晰读头图像，请抬手后再试。",
            "Failure":"读头没有完成这次采集，未打开应用。",
        }.get(type(exc).__name__, "读头比对未完成，未打开应用。")
        send("error", detail)
        raise SystemExit(1)
