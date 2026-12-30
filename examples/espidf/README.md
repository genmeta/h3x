# ESP32-C3、ESP32-C6、ESP32-S3 / ESP-IDF 验证

工程位于 h3x 仓库的 `examples/espidf/`。
保留独立 Cargo workspace，隔离 ESP-IDF 的工具链和目标配置，使用 `std`、
单线程 Tokio 和现有 `qrustls + ring`。包含三个可执行固件：

- `dependencies`：Tokio UDP 回环、带证书验证的 QUIC TLS 握手。
- `echo`：ESP UDP 后端的报文边界/截断/缓冲复用、32 位指标回绕及采样差值、完整 dquic 握手、一个双向流的回显及双向 FIN。
- `wifi`：SoftAP 网页配网、STA 自动重连、网络/IP 变化监听、双栈 STUN bootstrap、名称服务、根证书及裸 h3x HTTP/3 灯控。

`dependencies` 和 `echo` 的两端运行于同一芯片的 ESP-IDF/lwIP 回环接口。
C3 使用官方 QEMU，C6 使用 USB 连接的实物开发板；`wifi` 使用真实无线网络。

下方的 C6 实板和 C3 QEMU 结果均为历史记录，使用的版本见各节说明。

## 2026-12-08 C6 迁移后实板验证

设备为 ESP32-C6 revision 0.2 / 16 MiB Flash，原生 USB 端口为
`/dev/cu.usbmodem1411401`。使用 Rust 1.88.0、ESP-IDF v5.4.2 和 GCC 14.2.0。
对照 dquic 删除旧示例前的 `60feea4f^`，核对了组件、构建/烧录工具及应用源码；
证书、私钥、OCSP 和生成脚本与原 `dquic/examples/keychain/` 一致。
迁移后的示例使用本仓库 h3x 0.8，以及 crates.io 的 dquic 0.9.1、
qconnection 0.11.0、qtransport 0.3.0、qtls 0.2.1；共享 qbase/qrecovery 0.8。

| 固件 | 应用镜像（字节） | 应用分区剩余（字节） | 实板结果 |
| --- | ---: | ---: | --- |
| dependencies（dev） | 2,065,296 | 2,063,472 | UDP 回环、证书验证 TLS 握手、正常返回 |
| echo（dev） | 3,475,248 | 653,520 | 计数器回绕、UDP 边界/截断、QUIC 握手、18 字节回显和双向 FIN |
| wifi（release，`z`、fat LTO） | 2,444,704 | 14,266,976 | 联网、校时、STUN、HTTP/3 GPIO6 开关灯 |

前一轮单域名 Wi-Fi 应用镜像为 2.331 MiB，应用分区剩余 13.606 MiB。实际镜像与烧录文件
逐字节比对一致，烧录工具校验了写入摘要。刷入前的完整 16 MiB Flash 已备份，
并通过 `verify_flash` 与板上摘要比对。

正式客户端 IPv4 连续开关灯 20 次、空闲 65 秒后的开关灯 2 次，全部返回
HTTP/3 200，GPIO6 回读正确，最终为低电平。期间最低空闲堆 119,344 字节
（116.5 KiB），最大连续空闲块最低为 92,160 字节；未见 OOM、崩溃或自动重启。
主机 HTTP/3 回归覆盖开关灯、404/405/413、拒绝请求不写 GPIO 和连接终止；
Mac 接口选择回归也通过。

连续三次复位均获得 IPv4，最后一次正常启动 HTTP/3，随后 IPv4 和 IPv6
link-local 直连均返回 200。接口选择单元测试可这样复跑：

```sh
cargo test --locked --target x86_64-apple-darwin --features lamp-client --test components lamp_client
```

本轮实板定位并修复了两个问题：已保存凭据启动时，首次认证失败发生在配网
页面关闭之前，原逻辑不会重连，现在该阶段也会重试；Mac 客户端默认接口索引
0 时 IPv4 握手超时，指定实际 Wi-Fi 接口后成功，现在按系统选中的源 IP 查找
接口，并通过 `Dock::with_socket_factory` 和 `UdpSocket::bind` 绑定。
接口查询复用 UDP 后端已有的 `nix` 包，仅用于 Mac 的 `lamp-client`。

镜像、大小/内存摘要、原始串口日志、失败复现和回归脚本保存在忽略目录
`target/hardware/esp32c6/2026-12-08/`。本轮结果是有界验证，未覆盖长期运行和
IPv6 公网通信。

## 构建

需要 Rust 1.100.0 的 `rust-src`、Python 3.11、`ldproxy`、CMake 3、Ninja
和 libclang。目录中的 `rust-toolchain.toml` 固定 Rust 版本，`Cargo.lock`
固定 Rust 依赖。首次安装 SDK 应从非虚拟环境的 Python 启动，或使用已有
ESP-IDF 环境。SDK 和工具放在 `.embuild/`；完整首次安装建议预留至少 6 GiB。

锁文件保留 `libc 0.2.191` 和 `rustix 1.1.6`。`libc 0.2.192` 移除了
ESP-IDF 的 `flock` 声明，导致 `esp-idf-sys 0.39.0` 的编译期检查失败。
`rustix 1.1.7` 要求 `libc 0.2.192` 或更高版本。

```sh
cargo install ldproxy --locked
cd examples/espidf
python3 tools/build.py dependencies
python3 tools/build.py echo
```

默认构建 C3；构建 C6 时增加芯片参数：

```sh
python3 tools/build.py dependencies esp32c6
python3 tools/build.py echo esp32c6
```

C3 的 Rust 目标为 `riscv32imc-esp-espidf`，C6 为
`riscv32imac-esp-espidf`。两者共用 Rust 工具链、SDK 和应用代码，生成的
SDK 配置分别存放在 `target/esp32c3/`、`target/esp32c6/`。

`build.py` 自动启用 `firmware` 特性，使主机集成测试可以跳过三个固件目标。
直接用 Cargo 构建固件时也需要启用该特性。
`build.py` 先构建 SDK，再让 ring 使用其 GCC。它还生成含绝对分区表路径的
本地 sdkconfig defaults。脚本通过 `RUSTC_BOOTSTRAP=1` 启用 Cargo 的
`build-std`，应用代码使用稳定 Rust。

`.cargo/config.toml` 对此目标启用 `espidf_time64`，并为 Espressif GCC 14
补充与 `-mabi=ilp32` 一致的 `__ILP32__` 宏，供 ring 识别 CPU 字宽。
C 库关闭调试信息以控制临时磁盘占用；Rust ELF 保留调试信息。

## QEMU 执行

使用 ESP-IDF 官方安装器安装 `qemu-riscv32`，并满足本机动态库依赖。
安装与主机平台要求见 [ESP-IDF QEMU 指南](https://docs.espressif.com/projects/esp-idf/en/v5.4.2/esp32c3/api-guides/tools/qemu.html)。

使用 `.embuild/espressif/python_env/idf5.4_py3.11_env/bin/python` 运行：

```sh
python tools/qemu.py dependencies
python tools/qemu.py echo
```

这里的 `python` 指 SDK 的 Python 环境。脚本生成 4 MiB 完整 Flash 镜像，
使用 SDK 提供的 C3 revision 0.3 eFuse 默认值，禁用模拟网卡，并检查所有
成功标记以及 `Returned from app_main()`；超时或缺少标记返回失败。
串口日志与镜像在 `target/qemu/`。

本机已准备的临时工具可这样复跑：

```sh
export PATH="/private/tmp/dquic-esp-tools/bin:/private/tmp/dquic-wifi-tools/bin:$PATH"
export DYLD_LIBRARY_PATH="/private/tmp/dquic-esp-tools/qemu-libs/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
python3 tools/build.py echo
.embuild/espressif/python_env/idf5.4_py3.11_env/bin/python tools/qemu.py echo
```

临时目录可能在系统清理后消失；标准 SDK/工具安装可按前面的步骤重新准备。

## S3 Wi-Fi 固件

本配置面向 16 MiB Flash、8 MiB 八线 PSRAM 的 ESP32-S3 N16R8，
使用 USB 转串口的 COM 接口和外接 LED。
GPIO6 输出高电平时点亮 LED，板载 RGB 灯不参与灯控。主频设为 240 MHz。
S3 使用 Xtensa 架构，需要支持 Xtensa 的 Rust、rust-src、libclang 和
`xtensa-esp-elf` GCC。可用 [espup](https://github.com/esp-rs/espup) 安装
工具链并加载它生成的环境脚本。Xtensa 工具链需要支持 Rust 1.100.0 或更高版本。

在 `examples/espidf` 中运行，`PORT` 为 COM 口对应的串口路径，
`python` 使用 ESP-IDF 的 Python 环境。打开串口可能触发复位，看到
`READY: HTTP/3` 后再用手机配网。

```sh
RUSTUP_TOOLCHAIN=esp python3 tools/build.py wifi esp32s3
python tools/flash.py wifi PORT esp32s3
python tools/monitor.py PORT
```

烧录会更新引导程序和分区表，首次烧录前请备份 Flash 并核对原有布局。
S3 的 Wi-Fi 固件使用 `partitions.wifi.esp32s3.csv`，把 NVS 放在
`0x400000`、应用放在 `0x410000`。本次实板原有的 Arduino 应用和数据
都在前 4 MiB 内，因此不会被新应用覆盖。配网步骤和灯控客户端与 C6 相同，
重新配网使用 S3 的 BOOT 键（GPIO0）。

配网前还无法通过 SNTP 校时。冷启动时若 RTC 落后于固件构建时间，
先将其推进到构建时间，保留更新的 RTC。联网后仍由 SNTP 校时。
串口会输出 `CLOCK: unix=`。构建时间只是下限，长期离线时可能仍无法验证
新签发的客户端证书或 OCSP，正式部署需要可靠时钟。

S3 的 Wi-Fi 构建启用八线 PSRAM，单次分配超过 4096 字节时优先使用外部内存，
并为 DMA 及必须在片内分配的任务栈和驱动预留 64 KiB。参见 [ESP-IDF 外部 RAM 分配规则](https://docs.espressif.com/projects/esp-idf/en/v5.4.2/esp32s3/api-guides/external-ram.html)。
最初预留 32 KiB 时，`heap before Wi-Fi` 的默认堆总量由 359,984 字节增至 8,743,096 字节。
总量含外部内存，不能当作可供 DMA 或任务栈使用的片内空间。

同样标称 512 KiB，片内布局不同。本次 [S3](https://documentation.espressif.com/esp32-s3_technical_reference_manual_en.pdf#page=403)
把 SRAM0 的 32 KiB 分给指令缓存和指令 RAM，各 16 KiB，SRAM2 又划出
32 KiB 数据缓存，剩余 448 KiB 可存放普通数据。[C6](https://documentation.espressif.com/esp32-c6_technical_reference_manual_en.pdf#page=171)
的 512 KiB HP SRAM 均能通过数据总线访问。扣除驻留代码、静态数据和系统
保留空间，计入可用的低功耗内存后，两份实板日志中的默认堆相差约 44 KiB。
以下是 C6 历史记录和 S3 启用 PSRAM 前的实测，单位为字节。

| 指标 | C6 | S3 |
| --- | ---: | ---: |
| 默认堆总量 | 405,372 | 359,984 |
| Wi-Fi 启动前空闲 | 320,280 | 269,432 |
| Wi-Fi 启动后空闲 | 260,984 | 212,972 |
| Wi-Fi 启动阶段净减少 | 59,296 | 56,460 |
| Wi-Fi 启动后最大连续块 | 233,472 | 151,552 |

### S3 多连接实测

4 个独立客户端分别访问灯控首页、配网页面、开灯和关灯。满额时另两次接入均在
QUIC 握手后收到 `HTTP/3 server busy`。空闲客户端收到关闭通知的时间从旧版的
59.90 秒缩短到 15.11 秒，其他 3 条连接保持打开，新客户端随即补位成功。
每 8 秒请求一次配网页面的客户端在第 67 秒仍通过原连接收到 200。
这组测试中，片内专用预留从 32 KiB 增至 64 KiB 后，串口记录的
`internal_minimum` 从 4,935 字节提高至 31,287 字节。

另测 4 个客户端同时建连，首次收到完整页面用时 1.82–2.98 秒，第二次请求用时
65–135 ms。客户端发起关闭后，另一个客户端已收到 200 时，仍有 3 个旧客户端
在等待 QUIC 终止。以上是本次局域网观测值。

### 2026-12-15 S3 局域网灯控实测

同一台 Mac 使用 dquic 0.10.0 客户端，经 Wi-Fi 访问同一块 S3。两版固件都
启用了 PSRAM，使用相同的证书、时钟初始化和 release 参数（ring 的 C 代码均为 `-O3`）。服务端按
0.10.0、0.9.2、0.10.0 的顺序切换，分别测 6、12、6 次新连接。另在每版
各一条已建立的连接上连续开关 12 次。每组先开关预热一次，预热不计入中位数。

| 测量项 | 0.9.2 + 原 h3x 适配层 | 0.10.0 + 原生连接 |
| --- | ---: | ---: |
| 新连接握手 | 691.84 ms | 647.45 ms |
| 握手完成后到收到 HTTP/3 响应 | 182.39 ms | 178.48 ms |
| 每次握手和响应两段之和 | 891.68 ms | 829.67 ms |
| 两段合计的 P90 | 960.03 ms | 875.31 ms |
| 复用连接的单次开关 | 64.72 ms | 65.74 ms |

新连接到收到响应缩短 6.95%，已有连接的单次操作相差约 1 ms。每次请求
均核对 HTTP/3 200、响应 JSON 和 GPIO6 串口回读。数据不含关闭连接的等待时间，
也没有测量 LED 发光的时刻。此次对照使用的旧配置中，配网及灯控共享一个处理名额，手机页面仍占用
连接时另一个客户端会收到 `HTTP/3 server busy`。测速前遇到两次，连接释放后
重新预热，正式样本全部成功。

另对照相同的 1,658 字节灯控首页，两块板各取 5 次新连接。S3 握手及响应
合计中位数为 852.75 ms，C6 在 2026-12-12 的历史记录为 560.41 ms。
两次测试的日期和固件不同，无法单独归因于芯片差异。

### S3 新连接的 X25519 耗时

去掉诊断代码后，以相同方式预热并测量 12 次新连接开关灯，每次均核对
HTTP/3 响应和 GPIO6 回读。与上面的 0.10.0 数据相比，握手中位数由
647.45 ms 降至 297.50 ms，握手后到收到响应为 180.32 ms。逐次相加后，
总耗时中位数由 829.67 ms 降至 **475.48 ms**（减少 42.69%），
P90 由 875.31 ms 降至 493.28 ms。

同一块板、同一版 dquic 0.10.0 和同一个 Mac 客户端，协商结果为 X25519、
AES-128-GCM 和 ECDSA P-384。仅将 S3 目标的 C 编译参数改为 `-O2`，
Rust 的 release 配置不变。以下是每组 3 次完整握手的板端计时中位数。

| TLS 操作 | GCC 14.2 `-O3` | GCC 14.2 `-O2` |
| --- | ---: | ---: |
| X25519 密钥交换 | 355.20 ms | 27.55 ms |
| P-384 证书签名 | 143.19 ms | 143.81 ms |

从固件 ELF 测得，ring 的 X25519 标量乘法函数从 17,369 字节缩至 2,260 字节，
板上指令缓存为 16 KiB。另将两种编译结果放在同一诊断固件里，交替运行 6 对
相同输入，逐对核对公钥和共享结果。生成公钥和做标量乘法期间，指令总线
缓存未命中次数的中位数从约 166,423 降至 581，单独的标量乘法从
341.55 ms 降至 15.60 ms。计数器统计该时段内的全芯片活动。

[S3 的签名外设](https://documentation.espressif.com/esp32_s3_datasheet_en.pdf#page=5)支持 RSA。
另测 Mbed TLS 的 P-384 签名，用板上临时密钥，每次调用约 4,800 次
[硬件大整数乘法](https://docs.espressif.com/projects/esp-idf/en/v5.4.2/esp32s3/api-reference/kconfig.html#config-mbedtls-hardware-mpi)，
6 次均验签成功。对 130 字节消息签名，各去掉首轮，Mbed TLS 和 ring 的
中位数分别为 185.11 ms 和 143.22 ms。固件继续用 ring 签名。

### 2026-12-15 S3 板内灯控对照

在同一块 240 MHz S3 上用未启用 PSRAM 的临时诊断固件运行客户端和服务端，经 lwIP 回环
建立 QUIC 连接、验证灯控证书，并用 HTTP/3 交替请求开关 GPIO6。两版各
完成 8 次独立连接，响应和引脚回读均正确。去掉首轮开关后，取余下 6 次
的中位数。两版均使用 Xtensa Rust 1.88.0.0、ESP-IDF v5.4.2 和相同的
release 优化参数。

| 测量项 | dquic 0.9.2 + 原 h3x 适配层 | dquic 0.10.0 + 原生连接 |
| --- | ---: | ---: |
| 创建客户端到 QUIC 握手完成 | 2673.13 ms | 2062.40 ms |
| HTTP/3 等待 SETTINGS 到收到完整响应 | 360.02 ms | 371.96 ms |
| 每次握手和 HTTP/3 两段之和 | 3033.14 ms | 2434.23 ms |
| 创建客户端到连接关闭 | 9822.35 ms | 5872.90 ms |

两段合计耗时减少约 599 ms（19.75%）。该结果包含客户端和服务端两侧
协议栈变化，不能推算手机或 Mac 通过 Wi-Fi 控灯的延迟。
用灯控证书私钥单独签名 130 字节，6 次中去掉首次，P-384 签名中位数为
142.854 ms 和 142.822 ms。qtls 0.3.0 在 ESP-IDF 上替换了 P-256 密钥
交换和 AES-128-GCM 的实现，P-384 签名仍由 ring 0.17.14 在软件中完成。

## C6 Wi-Fi 配网与联网示例

```sh
python3 tools/build.py wifi esp32c6
python tools/flash.py wifi PORT
python tools/monitor.py PORT
```

`python` 指 SDK Python，`PORT` 使用 USB Serial/JTAG 串口，例如本次的
`/dev/cu.usbmodem1411401`。Wi-Fi 固件按体积优化构建 release，产物在
`target/wifi/riscv32imac-esp-espidf/release/`，使用 16 MiB Flash 分区表。
本机实测重新打开 USB 串口会触发一次设备复位；建议先打开监视器，再进行
手机配网。NVS 中保存的凭据不受普通复位影响。

配网由 ESP-IDF SoftAP 和 HTTP/3 提供。热点名称固定为 `smartdev`，密码 `12345678`。
网页内置于固件，不需要外网；浏览器需要支持 DHTTP mDNS E record 和 HTTP/3（例如 AnySee）。

1. 手机连接 `smartdev`，提示没有互联网时继续连接。
2. AnySee 打开 **https://init.device.dhttp.net/**，也可使用 **https://init.device~/**。
3. 页面自动扫描附近 2.4 GHz Wi-Fi，在下拉列表中选择 SSID，输入密码并保存。
   开放网络密码留空，SSID 最多 32 字节，密码为 8–63 字节或 64 位十六进制 PSK。
4. 页面显示连接成功后，把手机切回同一目标 Wi-Fi。设备 SoftAP 在 15 秒后关闭。
5. 打开 **https://walle.lamp.dhttp.net/**，通过“开灯”和“关灯”按钮控制 GPIO6。

灯控 API 是 `POST /lamp/on`、`POST /lamp/off`；直接在地址栏打开 API 会使用 GET，
请访问上述灯控首页。配网 API 为 `GET /scan`、`GET /status`、`POST /configure`。
它们分别监听在证书中的域名下，不需要输入固定 IP 或端口。

凭据保存在 NVS。配网完成后开机自动重连，并短暂提供 SoftAP；无法连接时热点保留。
APSTA 配网期间可能跟随路由器切换信道；手机若断开，重新连接 `smartdev` 后刷新页面。

重新配网：正常上电、等设备启动后，按住 **BOOT（GPIO9）至少 3 秒再松开**。
设备会重启并保持热点等待网页提交，热点名称和密码保持不变。
必须在松开后才重启，避免 [GPIO9 在复位时拉低进入下载模式](https://docs.espressif.com/projects/esptool/en/latest/esp32c6/advanced-topics/boot-mode-selection.html)。

需要彻底清除配置时，停止串口监视器并执行下列命令，再重新上电。
这会清除 Wi-Fi 凭据；SoftAP 名称与密码保持上述固定值：

```sh
python -m esptool --chip esp32c6 --port PORT erase_region 0x9000 0x6000
```

联网流程：

- `WIFI_EVENT`、`IP_EVENT` 通知 Tokio，周期快照补充 IPv6 地址生命周期变化。
  AP、STA 分别枚举 IPv4/IPv6；新地址调用 `Dock::use_socket`，过期地址撤销 Dock 路由并释放 socket。
- 提交新凭据后会重试临时认证失败；DHCP 成功即保存配网完成标志，复位后自动重连。
  SoftAP 仍延迟 15 秒关闭，完成标志的保存不依赖这段延迟。
- USB 供电的灯控示例使用 `WIFI_PS_NONE`，以提高 mDNS 多播接收的及时性。
  这会增加功耗；参见 [ESP-IDF Wi-Fi 省电说明](https://docs.espressif.com/projects/esp-idf/en/v5.4.2/esp32c6/api-guides/wifi.html)。
- 启动即注册两个原生 `ArcQuicEndpoint::listen` 监听器，HTTP/3 配网不等待外网或 SNTP。
  `init.device.dhttp.net` 使用 Loopback/Internal，`walle.lamp.dhttp.net` 使用 Loopback/Internal/External。
- 根证书来自 `keychain/root-bundle.pem`；各域名加载对应目录中的 fullchain、私钥和 OCSP。
  TLS SNI 和 HTTP authority 保留 `.dhttp.net`。
- ESP 自带的 mDNS 按网卡和地址族管理多播 socket，与远程上报共用 E=266 记录编码、主证书标记和设备序号。
  `init.device.dhttp.net` 映射为 `init.device._dhttp.local`，灯控同理。
  每个网络只发布该网卡上的实际 QUIC 地址，地址变化时撤回旧记录。
- STA 连上 Wi-Fi 并获得地址后，两个任务分别用 `SystemDns` 查询 `bootstrap.genmeta.net:20002`
  的 A 和 AAAA。每族独立将非空结果传给 `Dock::bootstrap4` 或 `Dock::bootstrap6` 后退出。
  空结果、错误或超时按 10 秒间隔重试。STA 地址变化时取消旧任务并清除旧引导地址。
  此处是 dquic 的 STUN 服务，不是通用 RFC STUN。串口输出本地/公网映射和 NAT 类型。
- 每次启动后，灯控等到 SNTP 首次校时成功才开始远程 DDNS 上报。校时回调会通知网络循环，
  即使 STA 地址没有变化也能启动上报。校时期间，配网、局域网灯控、mDNS 和 STUN 照常运行。
  串口应先出现 `NETWORK: time synchronized`，再出现 `heap DDNS starting`。
- `init.device.dhttp.net` 仅经 mDNS 发现。灯控订阅 `ArcAddrBook` 的 External 地址，
  保留直连地址及中继的 outer、agent。固件参照 `genmeta/ddns` 的 v2 协议，
  用灯控 P-384 私钥签名并以灯控证书建立双向 TLS，通过 HTTP/3
  向 `https://ddns.genmeta.net/api/v2/publish?host=walle.lamp.dhttp.net` 上报。
  远程 E 记录 TTL 为 30 秒。成功后每隔 20 秒上报一次，非空地址集变化时立即上报并重新计时。
  每次上报结束后释放连接，失败 5 秒后重试。服务端返回的租期只用于校验和日志。
  空地址集或断网时停止续租，已有记录随租约到期失效。
- 两个域名共享 HTTP/3 连接名额。开启 `CONFIG_SPIRAM_USE_MALLOC` 的 S3 为 4 个，
  仅用片内内存的 C6 为 1 个。名额在 QUIC 握手后分配，满额时新连接收到
  `H3_EXCESSIVE_LOAD`。同一连接内仍按顺序处理请求。
- 每次等待下一条请求流最多 15 秒，单个请求处理限时 12 秒。持续操作可以保持连接，
  配网状态返回 connected 后主动结束该连接。释放名额无需等待 QUIC 完全终止。

当前双域名固件为 2,493,920 字节（2.378 MiB），比前一轮增加 49,216 字节，应用分区剩余 13.559 MiB。
验证记录保存在 `target/hardware/esp32c6/2026-12-08/http3-provisioning/`。
本机真实 QUIC 测试覆盖双证书、路由隔离、配网页面与灯控首页。
ESP32-C6 已完成连续 10 次灯控（含空闲 65 秒后重连），无复位或 OOM；
SystemDNS 返回 IPv4/IPv6 bootstrap，并测得公网 STUN 映射。
已使用 ddns 仓库的 Mdns::query 从实际局域网发现两个域名的 IPv4/IPv6 和设备序号 0/1。
手机连接 SoftAP、AnySee 页面配网与切网操作由用户实际验收。

Wi-Fi 状态回归测试在主机编译实际 C 事件回调，用 SDK 调用替身验证首次配网重试、
DHCP 后立即保存完成状态，以及 15 秒内复位后的自动重连：

```sh
python3 tools/test_network_state.py
```

示例把 dquic 的 `ArcConnection` 直接传给 `H3Connection::new`，由 QUIC 连接提供本端角色。
两个灯控路由使用标准 `http::Request` 和 `http::Response`。
示例使用本仓库的 h3x 0.11 和 crates.io 的 dquic 0.14.0、qtls 0.5.1，
共同使用 dbasis 2.0.0。无需另外检出 dquic。
灯控客户端通过 `NameServices::insert` 指定设备地址，保留原始域名进行 TLS 验证。
当前示例未接入 DoH3。
样例证书和生成脚本位于 `keychain/`。

运行我们自己的 dquic+h3x 客户端（Mac Intel；其他主机替换原生 target）：

```sh
cd examples/espidf
cargo run --locked --target x86_64-apple-darwin --features lamp-client --bin lamp-client -- 192.168.5.183:4433 on
cargo run --locked --target x86_64-apple-darwin --features lamp-client --bin lamp-client -- 192.168.5.183:4433 off
```

若在仓库根目录执行，给 Cargo 加 `--manifest-path examples/espidf/Cargo.toml`，
避免选中 h3x 库本身。

IP 以串口 `NETWORK: IPv4` 为准。客户端显式绑定正确本地接口，保持 TLS
身份 `walle.lamp.dhttp.net` 并验证 `root-bundle.pem`，不关闭证书校验。客户端读完响应后
关闭 QUIC 连接，等待连接终止后打印结果并退出。连续测试时由脚本在两次调用间
执行 `sleep 3`，为 C6 回收连接留出时间。电脑与 C6 需要能够相互访问。

本机真实 QUIC/HTTP3 回归同时覆盖开关灯、405、404、413、错误请求不写 GPIO、
跨域名共享 4 个名额、超额拒绝、释放后重新接入和连接终止错误一致性。

```sh
cargo test --locked --target x86_64-apple-darwin --features wifi --test components
```

DDNS 测试使用本机临时端口，校验双向 TLS 身份、签名、中继及直连记录、地址变化和续租。

```sh
cargo test --locked --target x86_64-apple-darwin --features wifi --test publish
```

本次标准 curl/ngtcp2 的报错已通过解密后的实际报文定位：握手后收到
`0x3d7e90`（dquic 的 IPv4 ADD_ADDRESS 打洞扩展），随后发回 transport
`FRAME_ENCODING_ERROR`。本示例用 `use_socket` 发布地址、启用打洞通告；
标准互操作程序使用 `ephemeral_socket`。因此此 P2P 配置使用上述自家客户端，
不能把 curl 的失败归为 HTTP/3 响应编码错误，亦未为适配 curl 修改任何库。
本地诊断记录仅保存在忽略目录中。

### 间歇性超时与内存修复

曾实板捕获客户端握手无 ACK，以及握手后请求无响应。原始只读 USB 日志随后
捕获 `memory allocation of 34816 bytes failed`、`abort()` 和 `SW_CPU` 自动重启。
对照同一固件 ELF 的崩溃栈，失败分配来自 h3x 的 `RingChannel::new`：
DHTTP 为 256 个待处理请求预分配队列，而灯控只允许两个请求流。
设备自动重启后还需重新完成联网检查；因此客户端可能在这期间握手超时。

h3x 0.7 由应用调用 `accept_bi()` 接收请求流，移除了这条后台请求队列。
此前在旧固件中将队列改为按需分配后，仍复现 16 KiB 分配失败及自动重启。
临时分配诊断与主机完整调用栈进一步定位到 `Paths::send_via`：每条路径预分配
256 个 `GuaranteedFrame` 临时槽，在 C6 上占 16 KiB。ESP 改为按需增长，
非 ESP 保留原来的预分配；不限制帧数量或改变收发/重传逻辑。
ESP 堆日志按默认分配能力统计总量、当前空闲、历史最低空闲和最大连续空闲块。
客户端区分 QUIC 握手与 HTTP/3 请求响应超时。如需解密
客户端抓包，可显式设置
`SSLKEYLOGFILE`；其中包含会话密钥，只保存在本地诊断目录。

ESP-IDF 的 UDP `sendto()` 在 Wi-Fi TX 缓冲暂满时也可能返回 `ENOMEM`。
ESP-IDF 上的 `UdpSocket::send().await` 遇到 `ENOMEM/ENOBUFS` 时等待 10 ms
再提交同一批报文。直接调用 `poll_send` 时按原有逻辑返回错误。见
[ESP-IDF lwIP 限制说明](https://docs.espressif.com/projects/esp-idf/en/release-v5.4/esp32c6/api-guides/lwip.html#limitations)。

### ESP 内存预算

以下为 ESP 专用默认值，非 ESP 平台保留原值。数据和记录按需分配；
流控额度不是预分配的 RAM，表中限制也不能直接相加当作总堆占用。

| 项目 | ESP 预算/行为 |
| --- | --- |
| CRYPTO 发送 | 每加密级别 16 KiB 滑动窗口，随连续 ACK 回收的数据前移 |
| CRYPTO 接收重组 | 前向跨度 16 KiB、最多 64 段，超过返回资源错误 |
| TLS 握手 / 待发 flight | 各 16 KiB |
| TLS 证书链 / OCSP / session | 12 KiB、最多 4 张证书 / 4 KiB / 4 KiB |
| TLS 输入与 ClientHello 转接缓冲 | 每协程 1536 字节，原为 4096 |
| DataStream 接收 | 默认每流 4 KiB；读取后保持约 4 KiB 滚动窗口，移除原约 2 MB 扩窗 |
| 默认连接额度 / 并发流 | 16 KiB / bidi 2、uni 3；灯控的 bidi 初始额度显式为 8 KiB |
| 发包记录（每 PN space） | 64 条；恢复帧记录阈值 256，跳过的 PN 记录 128；满后等待 ACK/回收 |
| 收包记录（每 PN space） | 64 个 ACK 区间，不是只记 64 个包 |
| 收包 inbox | 每包类型 8 项 |
| UDP 传输缓冲 | ESP 每次一报，接收 1536 字节，QUIC 组包暂用 1200 字节 |
| 收包帧解析 | 复用初始容量为 8 帧的临时缓冲，整包解析成功后再交付 |
| 路径发送临时帧数组 | 按需增长，移除 16 KiB 初始分配 |
| h3 帧缓冲 / 接收和发送 body 窗口 | 4 KiB / 2 KiB 和 4 KiB，DATA 按块读取 |
| h3 QPACK | 灯控宣告的解码表和阻塞流额度为 0。库的编码表、阻塞字段、待发反馈、未确认引用各有 4 KiB 预算 |
| 联网探测 | HTTP 读缓冲 512 字节，探测响应限 1 KiB |

CRYPTO 发送窗口用 `SendBuf::max_data` 表示右边界，`poll_write` 满窗时等待 ACK。
连续确认释放前缀后，CryptoStream 用回收的字节数调用 `extend()`，继续接收 TLS 输出。

此前烧录版已通过 C6 自检。实板 41 次请求（含两次空闲 65 秒后的重连）
均返回 200 且 GPIO6 回读正确，采集期间没有 OOM、超时或自动重启；退出
USB 日志读取后再执行一次开/关，均通过，最终 GPIO6 为低电平。主机基础/
恢复/TLS/连接回归 596 项、传输与 UDP 回归 237 项及裸 h3x HTTP/3 回归通过。
这些为本轮有界验证，日志保存在忽略目录，不能替代长期运行测试。

## C6 上板执行

使用原生 USB Serial/JTAG 接口，`sdkconfig.defaults.esp32c6` 将控制台输出到
同一 USB 端口。下面的 `python` 仍指 SDK Python；串口路径以实际枚举结果为准。
刷入前可用 `python -m esptool --port PORT flash_id` 确认芯片与 Flash 容量，
再用 `read_flash 0 SIZE backup.bin` 备份原固件。

```sh
python tools/flash.py dependencies /dev/cu.usbmodem142401
python tools/flash.py echo /dev/cu.usbmodem142401
```

脚本将所选 Rust ELF 转为镜像，按 SDK 生成的偏移写入 bootloader、分区表和
应用，然后复位并检查所有成功标记及 `Returned from app_main()`。串口记录、
应用镜像和烧录日志保存在 `target/hardware/esp32c6/`。分区及镜像仍使用
4 MiB 布局，也可用于实际 Flash 容量更大的板子。

### 2026-11-26 C6 实板结果

| 项目 | 结果 |
| --- | --- |
| 芯片 / Flash | ESP32-C6 revision 0.2 / 16 MiB |
| 目标 / SDK | `riscv32imac-esp-espidf` / ESP-IDF v5.4.2 |
| 依赖链固件 | 编译、链接、实板 UDP 回环与 QUIC TLS 握手通过 |
| dquic 固件 | 计数器回绕、UDP 边界/截断、证书验证握手、18 字节回显及双向 FIN 通过 |
| 正常退出 | 两份固件均出现 `Returned from app_main()` |
| 依赖链应用镜像 | 2,018,064 字节 |
| dquic 应用镜像 | 3,469,568 字节 |
| dquic 剩余堆 | 初始化 399,520 字节；最低 177,088 字节；完成时 197,760 字节 |

实板串口记录仅保存在本地 `target/hardware/esp32c6/`，分别为
`dependencies.txt` 和 `echo.txt`。该次验证结束时板上保留 `echo` 验证固件。
原始 16 MiB Flash 已备份到 `target/hardware/esp32c6/original-flash-16mb.bin`，
记录了 SHA-256，并通过 `esptool verify_flash` 与板上原始数据比对一致。
该备份仅保存在本机，受 Git 忽略规则保护。恢复命令为：

```sh
python -m esptool --chip esp32c6 --port /dev/cu.usbmodem142401 write_flash 0 target/hardware/esp32c6/original-flash-16mb.bin
```

增加 C6 构建选择后，默认 C3 的完整固件构建及 QEMU 回显回归均通过。

## 2026-11-26 C3 QEMU 验证结果

| 项目 | 结果 |
| --- | --- |
| 目标 | `riscv32imc-esp-espidf` / ESP32-C3 revision 0.3 |
| SDK / C 编译器 | ESP-IDF v5.4.2 / Espressif GCC 14.2.0 |
| Rust / 模拟器 | Rust 1.88.0 / Espressif QEMU 9.0.0 (`20240606`) |
| Tokio / Mio | 1.47.1 / 1.0.4 |
| TLS | qrustls 0.23.46 / ring 0.17.14 |
| 依赖链固件 | 编译、链接、QEMU 执行通过 |
| dquic 固件 | 编译、链接、QEMU 执行通过 |
| 回显 | 18 字节校验一致，双向 FIN，正常返回 |
| 依赖链应用镜像 | 2,072,064 字节 |
| dquic 应用镜像 | 3,534,128 字节 |
| dquic 仿真剩余堆 | 初始化约 247 KiB；最低约 26 KiB；完成时约 48 KiB |

完整串口记录仅保存在本地 `target/qemu/dependencies.log` 和
`target/qemu/echo.log`。Flash 分区表与 SDK 生成结果已比较一致。
镜像大小对应上述验证构建，不是去除所有可选功能后的最小体积。

桌面验证覆盖 `qudp` 20 项、连接/密钥 17 项、计数器 8 项、流发送 14 项、
解析器 7 项。指标切换到 `AtomicUsize` 后重跑了计数器和流发送的 22 项，
并重编译、运行了 C3 回显固件。接收预算改为 1536 后，`qbase`、`qudp`、
`qprotocol` 的桌面回归共 471 项通过，C3 固件再次通过回显验证。
GRO 容量与截断修正后，`qudp` / `qprotocol` 的本机 118 项测试和 C3 回显通过。
Linux 后端及 15/32/64 段聚合测试通过交叉类型检查；测试链接遇到本机 Zig
不支持的 Cortex-A53 链接参数，Linux 的实际 GRO 收发未运行。Windows
UDP 后端在此前已通过交叉编译，运行时收发测试未在本机执行。
桌面入口为 `src/loopback.rs`，由本项目注册为 example，
与固件入口通过 `mod echo;` 共用同目录的回显代码。在仓库根运行：

```sh
cargo run --manifest-path examples/espidf/Cargo.toml --locked --target x86_64-apple-darwin --features echo --example esp-loopback
```

## 使用范围

- ESP UDP 后端要求绑定具体本地 IP，接口索引为零；不支持通配绑定或通过
  packet-info 指定另一源地址。不支持的请求返回明确错误。
- 单报文默认预算和本端 `MaxUdpPayloadSize` 默认值均为 1536 字节。
  ESP 每次处理一个 UDP 报文，Dock 接收缓冲为 1536 字节。Linux/Android
  开启 GRO 时，每槽按内核 64 段上限分配 `1536 * 64`，8 槽共 768 KiB；
  其他无 GRO 的桌面后端为 8 槽、共 12 KiB。聚合容量与发送 burst 的
  8 包上限独立，`udp_offload_opt` 保持默认开启。GRO 段长直接写入
  `Line.seg_size`，不额外处理截断前缀。仍检查 `MSG_TRUNC`，将较小调用方
  缓冲或超长报文导致的截断内容整包丢弃。示例同时缩小流控窗口和并发流数，
  见 `src/echo.rs`。
- 连接指标使用 `AtomicUsize`，累计 ACK 字节数允许回绕。采样增量使用
  `current.wrapping_sub(previous)`；C3/C6 上两次采样之间须少于 4 GiB。
  pending/inflight 各自需能由 `usize` 表示。密钥安全限制仍使用 64 位计数。
- 验证固件把编译时间设为测试时钟，并在无 Wi-Fi 的回环测试中启用 SAR
  熵源。实际联网应用需要自己的时间同步和熵源初始化；Wi-Fi/BT 与 SAR
  熵源的使用约束见 [Espressif RNG 文档](https://docs.espressif.com/projects/esp-idf/en/v5.4.2/esp32c3/api-reference/system/random.html)。
- 主任务栈配置为 64 KiB，Tokio 阻塞任务栈为 8 KiB。最低堆余量来自同芯片
  双端回环，C3 使用 QEMU、C6 使用实板，均不包含 Wi-Fi。实物 Wi-Fi、吞吐、丢包、NAT 穿越、迁移、
  断线重连和长期运行尚未验证。
