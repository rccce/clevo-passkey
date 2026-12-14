# Clevo 06CB:0078 macOS 用户态工具

**需要录入一次、以后本地比对？先看 [使用本地工具](使用本地工具.md)。** 以下是单帧和当次对照的诊断命令，不保存图像。

这是实验版用户态驱动，不是 Touch ID、Bitwarden 插件或系统登录驱动。无需切换 Windows，不安装 kext，不修改 EFI/SIP，不使用 sudo，不写入读头闪存，不注册指纹。单次采集模式在必要时上传原厂模块到读头 **RAM**，并执行当前这颗读头的临时校准；指纹像素和校准数据不写文件，不输出序列号。

## 从 macOS 运行

先完成只读关卡（已装 Python 3 和 Homebrew libusb 时，无需再装）：

```sh
python3 clevo0078.py --rom-info
```

把原厂 CAB 下载到下载文件夹。以下是微软目录的官方包，脚本会复核 CAB、内部 DLL 及模块/模板完整性；不执行任何 Windows 二进制。

```sh
curl -fL 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/driver/drvs/2018/05/fc272977-aa07-4c5c-9615-db6aa19ebeea_a39db82f80f6d8eaed8812310dbfac481ffe638b.cab' -o ~/Downloads/clevo-0078-vendor.cab
python3 capture0078.py --vendor ~/Downloads/clevo-0078-vendor.cab
```

上面第二条只校验文件，不打开 USB。成功后才运行：

```sh
python3 capture0078.py --vendor ~/Downloads/clevo-0078-vendor.cab --capture-once
```

先把手指移开，等校准完提示“现在请轻触读头一次”再碰。成功标志是 `PASS: sensor returned 8064 pixels`。如果出现错误，只发终端输出；不要发原始指纹、Windows Hello 数据或传感器序列号。不要用不匹配的 CAB 试刷。也可以传入从这个精确 CAB 提取的 `synaWudfBioUsb.dll` 给 `--vendor`。

## 依据与边界

- [微软 Clevo 驱动 5.5.2707.1073](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=59502547-75d2-4917-a27b-6350f64c379e) 精确匹配 `USB\VID_06CB&PID_0078`。INF 显示 Windows 使用 UMDF、WinUSB；不是把 DLL 加载进 macOS。
- DLL 静态交叉验证：ROM 命令 1 走单字节 `01` 及 38 字节响应；所需 USB 管道对应 bulk `0x01` OUT、`0x81` IN。这个读头版本的设备子类是 `0x10`，不同于该 DLL 需要额外长度前缀的子类。
- [同型号开源 Linux 项目](https://github.com/rsd/fingerprint-06cb-0078/tree/3ed20e039e39fdcc47c7d2c3c0cbac70d6368e09) 提供协议解析、临时模块和每机校准的实现。包内 MIT 代码及许可证见 `upstream/`。Mac 端在 libusb 用户态实现传输，拒绝未验证的硬件和包；没有打包原厂模块、指纹或个人校准数据。
- 已验证 ROM 回包、原厂 CAB 提取、两段校准和图像返回。新版移除不必要的宽高顺序限制，保留成功状态、报文长度和 8064 像素检查，并显示报文头实际尺寸。即使采图成功，也不代表匹配准确性或与 macOS 系统验证集成。

## 本地对照测试（不是登录认证）

用于验证两组实际图像是否能被同型号的 SIGFM 匹配器区分。先构建本地匹配器；它不访问读头：

```sh
bash matcher/build.sh --wheel
```

脚本使用局部 Python 虚拟环境中的预编译 OpenCV，不安装系统级 OpenCV；只编译很小的 SIGFM 几何模块。

编译后，使用刚才已通过校验的 CAB：

```sh
python3 compare0078.py --vendor ~/Downloads/clevo-0078-vendor.cab
```

先把手指移开，校准完成后按终端提示操作：三次参考指、两次同指、两次异指。每次先完全抬起，按回车后等触摸提示。只回传“同指分数 / 异指分数”两行，**不要发指纹图**。程序在内存里短暂保存图像，用本地进程管道计算分数，然后退出；不把图像、模板或序列号落盘。不设置解锁阈值，不替代 Touch ID，也不与 Bitwarden 联动。

单次小样本分开只证明这些样本可区分。它不测跨人误识、活体检测、跨日误拒，也不是认证保证。
