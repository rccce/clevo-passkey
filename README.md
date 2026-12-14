# Clevo Passkey · GitHub Actions 构建包（Intel）

这个仓库包把 **macOS 主应用和 Credential Provider 扩展壳的编译、打包和架构检查**交给 GitHub Actions。你的 Intel Mac 不必安装 Xcode。GitHub runner 会用预装的 Xcode。

**当前扩展壳会取消认证请求。** 它没有接通 Clevo 指纹或 WebAuthn、不会伪造验证成功。这次构建输出标记为 **未签名**，用于检查工程能否构建、扩展是否正确嵌入和架构是否正确。它不是可用的 Chrome Passkey 提供方，也不涉及系统登录。

## 首次构建

1. 把整个解压目录放在自己的 Git 仓库根目录，尤其要保留隐藏的 `.github/workflows/ci.yml`。建议用私有仓库；不要上传本地指纹模板、Windows CAB、证书、账号资料或 GitHub Token。
2. 提交到仓库默认分支。在 GitHub 打开 **Actions → Build Clevo Passkey (Intel) → Run workflow**。只手动运行，不会在每次提交时自动消耗用量。
3. 运行成功后，打开该次运行的 **Artifacts → clevo-passkey-intel-unsigned**。下载解压外层 artifact，里面有 `ClevoPasskey-Intel-Unsigned.zip`、`SHA256SUMS` 和 `build-info.txt`。
4. 只把 workflow 运行链接或失败步骤的日志发给我。没有接通提供方之前，不需要修改 Gatekeeper、SIP、系统登录设置，也不用再运行先前的指纹对照测试。

已有终端 Git 时，提交示例（先在 GitHub 创建空仓库，由你选择账号和可见性）：

```bash
cd ~/Downloads/clevo-passkey-ci
git init -b main
git add -A
git commit -m "Add Intel macOS build for Clevo Passkey"
git remote add origin https://github.com/你的账号/仓库名.git
git push -u origin main
```

可选命令 `gh workflow run ci.yml --ref main` 与网页的 Run workflow 等价；仅在你本机已登录 GitHub CLI 并推送到默认分支后运行。

## CI 检查

- [GitHub Intel macOS 26 runner](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)，避免 macos-latest 默认 ARM。
- 记录实际 Xcode、SDK、系统和 XcodeGen 版本。构建要求主程序与嵌入扩展均是 x86_64，并验证扩展点标识。
- Actions 依赖固定到指定提交，工作流只授予仓库读权限；不读取签名 secrets、不生成 GitHub Releases、不部署。
- 本次只做 Linux 上的配置、脚本和打包流程检查，尚未提交到 GitHub 仓库或在 macOS runner 上实际运行。首跑日志是验证 Xcode 编译的依据。

## 下一步边界

要让 Chrome 或系统识别它为软件 Passkey 提供方，仍需接入经验证的本地匹配与独立凭据密钥、打包完整扩展、验证 [AutoFill Credential Provider entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.authentication-services.autofill-credential-provider) 和签名／配置，再跑本机 WebAuthn+PRF 验收。不把任何系统口令、真实保险库、指纹模板上传给 GitHub；签名也不应使用仓库正文或明文日志。这里没有实现 USB FIDO2，并不等同于 YubiKey Bio。

### Previous CI checkpoint: localhost credential core

The previous unsigned workflow compiled and ran tests for the separate localhost-only
ES256 core. Its registration output uses none attestation; assertion signs the
authenticator data and the current client-data hash. Tests supply only synthetic
match results; the shipping extension still cancels all requests, so it cannot use
that path. No PRF or persistent key storage is implemented in this checkpoint.
Do not install the unsigned artifact or use it with any real account.

Remaining acceptance on the target Mac: sign app + extension with the AutoFill
capability; make the real matcher fail closed and match once per request;
store a disposable localhost-only key in Keychain; verify browser registration,
assertion and rejection after a wrong finger. PRF is a separate later test.

### Live reader bridge (unsigned CI)
- The extension accepts only `localhost`; no silent assertion. It requires an
  authenticated reply to a fresh nonce bound to that exact request. The temporary
  helper code is entered only in the native Clevo sheet, never in the browser.
- The helper runs in your existing reader virtual environment, is local-only,
  and uses the existing encrypted template. It waits for manual confirmation in
  Terminal before each capture. Test harnesses can replace the sensor in their own
  process; the helper command has no mock flag. No biometrics leave the helper.
- This is not a security boundary against malware running as your local user.
  The pairing code is ephemeral and must not be shared. No claims of liveness,
  secure hardware key storage, USB FIDO2, or PRF are made.
- CI compiles unsigned. Before any hardware/browser test, the host and extension
  need compatible Apple signing/profiles for AutoFill and Keychain. Keep those
  signing materials outside the public repo. Don't install the unsigned zip.
