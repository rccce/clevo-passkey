# Clevo Authorization Lab

第一次提交只验证系统授权插件的原生 C 接口与失败处理。
提供真实 AuthorizationPluginCreate 入口，但只接受测试机制名且只返回拒绝。
不接指纹、不访问密码、不安装插件、不写授权规则，更不会参与真实 Mac 登录。
测试程序在自己的进程调用回调，不声称测试过系统授权服务，也不生成发布包。

CI：在 Actions 手动运行 **Build Clevo Authorization Lab (Intel)**。这与原来的
Passkey/AutoFill workflow 独立，不涉及任何 Apple 账号或签名材料。

离线测试：

```
cc -DCLEVO_AUTHZ_TEST -std=c17 -Wall -Wextra -Werror AuthorizationLab/Mechanism.c AuthorizationLab/tests/test.c -o /tmp/clevo-auth-lab-test
/tmp/clevo-auth-lab-test
```

## 实际授权引擎验证

机制在每次有效调用时均通过 `SetResult` 明确拒绝，包括系统再次调用同一个实例的情况。
测试规则只允许一次尝试，不引用任何系统登录规则。
2026-12-14，独立桌面测试在 Intel macOS 上确认插件被调用、拒绝回调成功、客户端收到
`errAuthorizationDenied`（-60005），且测试规则和插件均已移除。
这不是指纹匹配、登录、锁屏或系统凭据的验证。

GitHub Actions 的 **Run Clevo Authorization Engine Lab (Intel)** 是独立的手动测试，
只允许在一次性 GitHub 托管运行器修改临时授权规则。不要从真实系统运行该脚本。
独立编译 workflow 不安装插件。不要让任何授权进程从下载目录加载旧 Python 匹配器。
