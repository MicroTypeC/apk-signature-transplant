# APK 签名完全替换（V1 + V2/V3 签名移植）

把**原版 APK 的整套签名**——V1 的 `META-INF/*.SF` / `*.RSA`，以及 APK Signing Block 里的
v2 / v3 / v3.1 / source-stamp / verity-padding 等全部 id-value pair——原样搬到**改版 APK** 上，
让系统与签名查看工具读到的**证书集合、签名方案**与原版完全一致。

> **这不是伪造签名。** 没有原私钥时，签名块里的内容摘要必然与新文件不匹配，
> `apksigner verify` 必然失败——这是数学结果，由设备侧的 **核心破解 / 签名校验补丁** 豁免。
> 移植解决的是「证书身份 / V1+V2+V3 方案结构 / 系统应用更新的签名判据」这一层。

[English](#english) | 简体中文

---

## 它解决什么

- 改包后只剩 V1、或者 MT 管理器里「签名方案显示变了」；
- 手工替换 `CERT.RSA` / `CERT.SF` 后，查看工具里证书像了，但 V2/V3 签名块没了；
- 系统应用的 `/data` 更新因**证书集合不一致**在开机扫描时被丢弃、回落 `/system` 原版。

它**不解决**：密码学上的「过签」（没有原私钥不可能），也不解决 `/system` 分区
dm-verity / AVB 的还原（那是另一回事，见 [docs/技术说明.md](docs/技术说明.md)）。

## 快速开始（Windows 一键）

1. 下载本仓库（`Code → Download ZIP`）解压，进入 `windows\` 目录；
2. 把两个 APK 放进 `windows\` 或 `windows\输入\`（也可以直接拖拽）：
   - `原版.apk`：带完整 V1+V2+V3 签名的官方包（**签名来源**）
   - `改版.apk`：已经改好的包（**要替换签名的目标**）
3. 双击 **`签名替换.exe`**：
   - 两个文件时会自动识别：**有 v2/v3 签名块的那个 = 原版**，另一个 = 改版；
   - 或者按屏幕编号提示手动选；
4. 确认后输出 `windows\输出\<改版文件名>_已替换签名.apk`；
5. 屏幕自检 4 项全 PASS 即可用（安装时核心破解要开着）。

命令行：

```powershell
签名替换.exe 原版.apk 改版.apk [输出.apk] [-y]
签名替换.exe --list                # 列出可识别的 APK（大小 / V1 / 签名块）
```

也可以把两个 APK 拖到 `签名替换.cmd` 上（顺序无关，自动判断）。

> 首次运行可能被 SmartScreen 拦（未知发布者）：点「更多信息」→「仍要运行」。
> 程序是本仓库源码编译的 .NET 小程序，不联网、不依赖 Python。

## 工作原理

1. **剔除**目标 APK 里旧的 `META-INF/CERT.SF`、`CERT.RSA`、`MANIFEST.MF`
   （不剔会报 `Unexpected metadata`）；
2. **zipalign `-p -f 4`**：重新打包后未压缩条目需要 4 字节对齐；
3. **追加**原版的 V1 三个文件（字节原样）；
4. **注入**原版 APK Signing Block：定位 EOCD → 中央目录偏移 → 块写在中央目录之前 → 回写 EOCD 的 CD 偏移。
   签名块内部**没有任何绝对偏移字段**，所以放到任何位置都合法；
5. **自检**：V1 字节一致 / 签名块逐字节一致 / pair 一致 / ZIP 完整性。

### 目录

```
windows/
  签名替换.exe      一键程序（C# 编译，.NET Framework 4.x，不依赖 Python）
  签名替换.cs       上面 exe 的 C# 源码
  签名替换.cmd      命令外壳（拖拽 / 双击）
  签名替换.py       同一套逻辑的 Python 源码（纯标准库，可读可改）
  使用说明.txt
  zipalign.exe      Android SDK build-tools 34.0.0 的 zipalign（Apache-2.0，见 NOTICE）
docs/
  技术说明.md       更多原理、坑、还原判据、边界表
  环境能力报告.md   本机工具链体检与实测
  签名替换报告.md   InstallerX ← MIUIPackageInstaller 实测核对报告
tools/
  demo_mkmod.py     造「改版」样本（自测用）
```

## 验证（实测）

- V1 的 `CERT.SF` / `CERT.RSA` / `MANIFEST.MF` sha256 与原版逐一相同；
- APK Signing Block 逐字节相同（v2 / v3 / verity-padding pair 一致）；
- 证书 DN / SHA-256 / 公钥 / 签名算法与原版相同；
- `apksigner verify` 只报 `CHUNKED_SHA256 digest mismatch`（预期）；
- `zipalign -c -p 4` 通过；`zipfile.testzip()` 通过；
- 案例：`InstallerX-Revived ← MIUIPackageInstaller`（MIUI 证书 `c9009d01…9025`），
  翻译_5.14.3.40、安全服务、智能断充。

## 已知限制

- 没有原私钥不可能过签；摘要不匹配是预期；
- 仅支持单签名者结构；未处理 ZIP64（>4GB）；
- `MANIFEST.MF` 保持原版内容（条目不覆盖改版新增文件，不影响证书身份）；
- 签名替换后不要再改包；
- 仅在自有设备 / 获授权的研究场景使用，不要用于冒充他人应用分发。

更多细节：[docs/技术说明.md](docs/技术说明.md)

---

<a id="english"></a>
## English

Transplant the **complete signature set** of an original APK (V1 `META-INF` files plus
every id-value pair of the APK Signing Block: v2 / v3 / v3.1 / source-stamp / verity-padding)
onto a modified APK, so that signature viewers and PackageManager see the original
certificate set and the same signature scheme structure.

This is **not** forging a valid signature: without the original private key the content
digests cannot match and `apksigner verify` will fail — that is expected. The device needs
a signature-verification patch ("core patch").

**Windows quick start:** put `原版.apk` (original, signed) and `改版.apk` (modified) next to
`windows\签名替换.exe` (or in `windows\输入\`) and double-click it. The APK that carries a
v2/v3 signing block is auto-detected as the source. Output goes to `windows\输出\`.

```powershell
签名替换.exe 原版.apk 改版.apk [输出.apk] [-y]
```

Everything is native (.NET 4.x exe, C# source included; a stdlib-only Python implementation
is included too). `zipalign.exe` from Android SDK build-tools is bundled under Apache-2.0.

## License

MIT — see [LICENSE](LICENSE). Bundled `windows/zipalign.exe` is from the Android Open
Source Project (Apache-2.0); see [windows/NOTICE-zipalign.txt](windows/NOTICE-zipalign.txt).
