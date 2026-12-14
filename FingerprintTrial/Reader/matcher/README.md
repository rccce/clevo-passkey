# 06CB:0078 成对图像评分器

本地实验工具，只比较两个触摸样本。**不会注册指纹、认证身份、调用 Touch ID 或修改系统设置。** 不要把两张原图、模板、特征点或序列号上传给他人。

## 构建与自检

从解压后的项目根目录运行（不使用 sudo）：

```sh
bash matcher/build.sh --wheel
```

推荐 Intel macOS Tahoe 使用这条命令。需要标准 CPython 3.9–3.15（支持 venv 与 pip，非 free-threaded）和 Xcode 命令行工具的 c++。脚本在 matcher/.venv 安装 [OpenCV headless 5.1.0.95](https://pypi.org/project/opencv-python-headless/5.1.0.95/) 和对应的 NumPy 预编译包，初次构建需要联网，不自动从源代码编译 OpenCV。此版 OpenCV 提供 macOS 15 及以上 Intel 的二进制包。只在本机编译小型的角度评分模块；.so 是加载名，macOS 上使用 -dynamiclib 构建。

若已安装 OpenCV C++ 库（pkg-config 可找到 opencv4 ≥ 4.5 或 opencv5），可以改用 `bash matcher/build.sh --native`，直接链接随附 SIGFM 原始 C++ 实现。两种方式都会生成 `matcher/sigfm-pair` 并自动做离线自检。可随时运行 `python3 -IB matcher/selftest.py` 重测，不依赖 USB 或用户指纹。

## 输入输出

父程序将参考样本、待测样本依次送到标准输入，随后关闭写端。每张是 **56 行 × 144 列**，按行排列的 8 位灰度图，无文件头、无填充，严格 8064 字节。两张合计 16128 字节，不转置。只在内存中处理，不调用网络，不写入图片、特征或日志。进程退出不等于承诺操作系统永不换页。

- 退出 0：标准输出一行非负整数。0 是有效低分。该分数不是百分比或概率。
- 退出 2：输入长度或参数错误。退出 3：任一样本少于 25 个关键点，应重采。退出 4：评分错误。其他非零退出也应中止比较，不能当作 0 分。
- 每像素按最近邻平铺成 2×2（112 行 × 288 列），无增强或翻转。以登记样本作 k-NN 查询，待测样本作被检索集合，交换顺序可能改变分数。先移开手指再重新按压；重复使用同一帧不算一次验证。

## 证据与局限

- [对应设备的 Linux 分支](https://github.com/rsd/libfprint/blob/f9c60a25c95b8fcf805812bae1ddb984e2e568d9/libfprint/drivers/synaptics0078.c) 使用 18 个登记样本，任一得分不低于 105 即命中。这个阈值只用于对照，不能当作本机已校准的安全阈值。小面积传感器上，同一手指不同部位可能几乎没有重合。单对低分不能说明指纹不同。
- [原项目 B3](https://github.com/rsd/fingerprint-06cb-0078/blob/3ed20e039e39fdcc47c7d2c3c0cbac70d6368e09/research/steps/b3-results.md) 在一人、十指、同一时段的 200 张图上反复抽样。各次比较不独立，也非跨用户验证。其统计不能直接外推到这台电脑。这里的自检仅验证输入边界、质量门槛、相关与无关的合成随机纹理得分，不代表真人识别成功或安全性验证。
- [固定版 SIGFM](https://github.com/rsd/libfprint/tree/f9c60a25c95b8fcf805812bae1ddb984e2e568d9/libfprint/sigfm) 在设备分支中使用，不代表官方 libfprint 主线支持。sigfm/ 收录未经修改的四个源文件及 LGPL-2.1-or-later 授权文本；版权归 Matthieu Charette、Natasha England-Elbro、Timur Mangliev 等原作者。此目录的封装、构建和自检代码同样以 LGPL-2.1-or-later 提供（见 sigfm/COPYING）。
- 2026-12-14 适配：pair.cpp 调用原 C++ 库；score_pair.py 改由 OpenCV Python 接口提取 SIFT、生成匹配并按原规则筛选和去重，geometry.cpp 复用原版角度计分循环。合成纹理回归在 Linux x86-64 的原版 C++ / OpenCV 4.10 与 wheel / OpenCV 5.1 上通过；未在该 Mac 上运行。不同 OpenCV 构建或浮点实现可能导致细小的分数差异。

### Offline candidate: require reciprocal agreement

The legacy local trial uses the highest score from five enrolled references.
A single high-scoring reference can therefore decide the result. The
experimental consensus module keeps the existing threshold, counts a vote
only if both comparison directions meet it, requires two distinct reference
votes, and excludes exact feature duplicates (including the probe itself).
This can reject some genuine samples too. It is not linked into the
installed application, operating-system authentication, or any passkey
flow.

From the Reader directory, run:
  python3 -B -m matcher.test_consensus
For the optional real SIGFM smoke test, use the existing matcher Python
environment with OpenCV and geometry.so built, and append --with-matcher.
Both modes use generated data; they do not open USB or any user template.

These checks demonstrate that the candidate blocks the single-reference
and one-direction decision paths. They do not tell us which path caused a
particular hardware observation, or establish a biometric error rate.

Offline comparison command (same prepared matcher environment):
  python3 -B -m matcher.benchmark_consensus

With the default deterministic seed, twenty procedural ridge identities
gave 60 same-identity and 1,140 different-identity trials. At the unchanged
105 threshold, the original rule rejected 0/60 same-identity trials,
and the two-reference reciprocal rule rejected 4/60. Both accepted 0/1,140
different-identity trials. The smaller eight-identity run is a smoke
check, not an independent dataset. The data was generated, captured
nothing from the device, and does not establish biometric accuracy.
The optional FVC DB4-B archive reader was not used for these results;
the university download was unavailable in this run.
