# Clevo 指纹试用
在 Intel Mac 上运行 `bash setup.sh`，不用 sudo，不用完整 Xcode，不用开发者账号。
首次需要联网下载原厂 CAB 和 Python 依赖。如果旧 CAB 仍在下载目录且校验相符，会直接复用。
安装后读头组件放在 `~/Library/Application Support/ClevoFingerprintTrial/Reader-v2`，后续可以直接在 Finder 双击应用。App 路径变化不会影响读头组件。
录入只生成这一版独立的加密模板，旧工具的文件不读不改。录入步骤为 5 次参考指，2 次同指，2 次异指。
录入完成后使用“用指纹打开试用便笺”。口令仅用于解密本地模板，不是 Mac 密码、不会保存。
它不保护真实秘密；没有做活体检测，也没有校准误认率。不开网络监听，不接管系统登录、不存照片、不改 EFI。
试用模板：`~/Library/Application Support/ClevoFingerprintTrial/fingerprint.c78`。删除应用文件夹不会删除模板。
如果要卸载，先退出应用，再删除应用文件夹；也可以单独移除 Reader-v2 运行目录。若还需要删除模板，单独删除上面这一份。
