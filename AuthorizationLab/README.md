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

下一阶段：只在可回滚的独立 macOS 上验证真正的授权引擎能加载组件，
使用无系统特权的独立测试权限，保持原生规则与密码回退。此前还需设计并
验证匹配进程的身份、请求绑定、失败即拒绝、取消以及超时行为。旧 Python
验证器不能直接作为系统授权里的可信子进程，尤其不能由特权进程从下载目录加载。
