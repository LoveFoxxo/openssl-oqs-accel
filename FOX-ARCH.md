# fxo：新模块的目录、契约与边界

本文只描述本轮新增的东西。上游代码一行未改，公开头文件一个未动——`include/openssl/` 里没有新增文件，`libcrypto` 的导出符号表不变：ELF 侧靠默认 `-fvisibility=hidden`（我们不加 `OPENSSL_EXPORT`），Windows 侧靠由 `util/libcrypto.num` 生成的 `.def`，`fxo_*` 都不在内。

## 一、目录

```
include/crypto/fox/            # 内部头文件，不安装、不导出
  fxo_iso/fxo_iso.h            # 9 个加固维度的公共底座
  fxo_sha512x/fxo_sha512x.h    # SHA-512 + 128 位计数器 XOF
  fxo_big/fxo_big.h            # 任意精度整数 / 高斯整数
  fxo_lap/fxo_lap.h            # 可逆复数 lane 变换
  fxo_root/fxo_root.h          # 完美幂筛查与结构化派生
  fxo_kdf/fxo_kdf.h            # 内存硬 KDF
  fxo_sample/fxo_sample.h      # 无偏采样
  fxo_random/fxo_random.h      # HMAC-SHA512 DRBG
  fxo_box/fxo_box.h            # 守卫页 + 能力门控的秘密盒子
crypto/fox/<模块>/             # 实现，一律 C11，零 libcrypto 依赖
test/fox/                      # gtest 套件 + 独立 CMake 工程
build-aux/fox/run-tests.ps1    # 一键配置/编译/跑测
external/googletest/           # 随包携带的 googletest 1.18.0
```

`crypto/fox/build.info` 已挂进 `crypto/build.info` 的 `SUBDIRS`，perl/CMake 两条构建链都会把它编进 `libcrypto`。**注意**：本机没有 perl，`Configure` 链没能实际跑通验证；首次在新机器上构建前，建议先 `perl Configure VC-WIN64A no-tests` 做一次配置冒烟，通过后再全量构建。若临时想排除它，把 `crypto/build.info` 末行的 `fox` 去掉即可。

## 二、九个模块各自解决什么

| 模块 | 解决的问题 | 关键约束 |
|---|---|---|
| `fxo_sha512x` | 任意长度输出、可寻址、可复现的摘要流；标签唯一 | 128 位块计数器（2^128 块），前缀一致性由计数器保证，不靠缓存 |
| `fxo_big` | 超出 64/128 位的整数与高斯整数 | 32 位 limb 向量，容量只受内存限制；所有尺寸先查溢出 |
| `fxo_lap` | 可逆的"拉普拉斯式"系数变换（二项式变换 × 几何衰减） | 模 2^32 上 Pascal 矩阵行列式 ±1、衰减因子取奇数，逆变换精确 |
| `fxo_root` | 拒掉"本身是某个整数 k 次幂"的密钥材料 | k ≤ 64，二分 + 幂比较，带提前退出；只做结构筛查 |
| `fxo_kdf` | 让每次猜测都必须持有 m KiB 内存 | 数据相关索引，换取内存硬性；已声明非恒定时间 |
| `fxo_sample` | 无模偏的均匀抽样、置换、去重抽样 | Lemire 阈值拒绝；不依赖被选值的代数结构 |
| `fxo_random` | 可复现、可自检的 DRBG | HMAC-SHA512，重播种计数上限 2^48 |
| `fxo_box` | 秘密只在显式 open/close 窗口内以明文存在 | 前后守卫页、`PAGE_NOACCESS`、进程能力值；摘要无需开箱 |
| `fxo_iso` | 9 个维度：内存、存储、页权限、缓存、原子性、常数时间、擦除、对齐、屏障 | 统一入口，全部模块复用 |

## 三、对着你列的那几条，逐条落地

- **2-1 抗 n 次方根降维爆破** → `fxo_root`：候选值若等于 `a^k`（k ≤ 64）直接丢弃；派生时强制最高位、奇数、Hamming 重量 40%–60%。这是**结构筛查**，不是"数学上成功概率为 0"的证明——根提取的难度仍然由底层群决定，我们不能替数学下结论。
- **2-2 / 2-9 拉普拉斯虚数变换与大数引擎** → `fxo_lap` + `fxo_big`：32 位 lane 上的可逆复变换，配合任意精度整数与高斯整数；「超算/量子量级整数严格相等表示」在实现上就是"受限于内存的 limb 向量"，不做超出硬件的承诺。
- **2-3 抗超大 IO 密钥爆破** → `fxo_kdf`：m 可到 1 GiB、t 到 32，每次猜测的内存成本线性上升。
- **2-4 抗群论无限变换枚举** → `fxo_sample`：抽样只依赖 CSPRNG 输出，不经过任何群运算，因此两次抽样之间没有可枚举的代数关系。
- **2-5 / 2-6 巨容量 SHA-512 与唯一标定量串** → `fxo_sha512x`：计数器寻址的 XOF + `fxo_xof_tag`（key、label、payload 三者绑定，输出小写十六进制）。
- **2-7 与 OpenSSL 4 的随机特征幂等** → 随机源本身仍来自 OpenSSL；`fxo_random` 只提供**可复现**的确定性流，同种子必同流（有测试锁住），用于让"随机性"可被检验而不是只能相信。
- **2-8 类 ring0 盒化** → `fxo_box`：守卫页 + 页权限 + 能力值。诚实说明：进程内库拦不住能读任意内存的代码，真正的隔离在 OS/虚拟化层，这一层只是把"误用"和"随手可读"挡掉。

## 四、九维加固（对应你说的第 3 条）

| # | 维度 | 落点 |
|---|---|---|
| 1 | 内存安全 | 全部入口参数校验；分配前 `fxo_iso_mul/add_overflow` |
| 2 | 存储安全 | `fxo_iso_alloc` 零初始化，`fxo_iso_free` 擦除后释放，带 magic 防盗释放 |
| 3 | 页权限 | `fxo_iso_protect` / `fxo_box` 的 `PAGE_NOACCESS` 守卫页 |
| 4 | 缓存 | `fxo_iso_scrub`：擦除后逐 64 字节 `_mm_clflush` |
| 5 | 原子操作 | `fxo_iso_atomic_*`（Interlocked / `__atomic`） |
| 6 | 常数时间 | `fxo_iso_ct_equal/ct_select`；能力值比较走常数时间 |
| 7 | 计算安全 | 尺寸算术全部先检查再使用；不产生"先乘后查"的中间量 |
| 8 | 传输流安全 | XOF 流按位置寻址、带域标签，跨流不可拼接 |
| 9 | 执行安全 | 无全局可变状态；`fxo_iso_barrier` 显式屏障 |

## 五、怎么跑

```powershell
pwsh -File build-aux/fox/run-tests.ps1          # 配置 + 编译 + ctest
pwsh -File build-aux/fox/run-tests.ps1 -Clean   # 清空 build/fox-tests 重来
```

googletest 1.18.0 已随包放在 `external/googletest`，不联网、不依赖机器上装过 gtest。当前结果：**40 个用例 / 9 个套件全绿**。

## 六、还没做的

1. 把 `fxo_sha512x` 切到 libcrypto 的 `SHA512_*`，去掉重复实现；
2. `fxo_big` 补大数除法/模逆，`fxo_root` 才能支持任意 k 的精确根；
3. Linux/GCC + ASan/UBSan 一轮；
4. `Configure` 链路的构建冒烟（本机无 perl）；
5. 把 `oqs_accel` 的计时门控改成显式配置（见 `FOX-AUDIT.md` F-01/F-02）；`ml_kem`/`oqs_accel` 按九维逐点改造（语义不变，只换写法）。
