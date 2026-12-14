"""Connect the temporary bridge to the installed Clevo diagnostic reader."""
import sys

def hardware_gate(reader_dir, vendor):
    # Load the user's existing, previously tested local driver. No OS hooks.
    root = reader_dir.resolve(strict=True)
    if not (root / "local0078.py").is_file():
        raise RuntimeError("找不到 clevo0078-macos-local 本地工具")
    sys.path.insert(0, str(root))
    import local0078 as local
    import template_vault as vault
    from fingerprint_profile import decode
    local.preflight()
    p = local.vault_path()
    if not p.is_file():
        raise RuntimeError("没有找到加密模板，未打开读头")
    try:
        profile = decode(vault.read(p,local.password("本地模板口令：")))
    except vault.InvalidVault:
        raise RuntimeError("模板口令不对或文件损坏；未打开读头。") from None
    module, tmpl = local.prep_payloads(vendor)
    print("先别碰读头，等校准完成。", flush=True)
    with local.calibrated_session(local.BulkUSB(),module,tmpl) as (wire, program):
        feature = local.capture_features(wire,program,"用录入的手指批准这次本机测试签名",set(),
                                         say=lambda s:print(s,flush=True))
    return bool(local.best_score(profile.reference,feature) >= profile.threshold)
