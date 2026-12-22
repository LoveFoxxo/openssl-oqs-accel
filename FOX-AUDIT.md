# fxo 自研代码审计（2026-12-22）

审计对象：本分支内由我们自己写的部分，不含上游 OpenSSL 与第三方 vendor。

- `crypto/oqs_accel/oqs_accel.c`（528 行）
- `crypto/ml_kem/ml_kem.c` 中的加速分派点（2304 / 2386 / 2485）
- `cmake/Ossl*.cmake`、`build-cmake.ps1`、`build.info`
- 本轮新增的 `crypto/fox/`、`include/crypto/fox/`、`test/fox/`、`build-aux/fox/`

结论：**没有发现可被远端触发的内存安全缺陷**；但有 4 个运行期行为问题（其中 2 个会让"加速"在用户不知情时静默失效）、3 个契约/可维护性问题。新增模块按同一套标准自查，问题列在第五节。

## 一、oqs_accel.c

| 编号 | 级别 | 位置 | 问题 | 处置建议 |
|---|---|---|---|---|
| F-01 | 中 | `oqs_accel.c:315,321,328` | 是否启用加速由**现场计时**决定：`t_oqs <= t_native`，16 轮，`ossl_time2ticks` 在 Windows 上粒度可能为 0，两值都可能为 0；`t_native != 0` 守卫把这些情况一律判成"不加速"，且不报错 | 改为显式配置（`OPENSSL_OQS_ACCEL=require` / `auto` / `off`），计时只作为**诊断输出**，不参与决策 |
| F-02 | 中 | `oqs_accel.c:283-330` | 首次调用要跑 3 组 × 16 轮基准（keygen/encap/decap），在 `CRYPTO_THREAD_run_once` 内串行执行；首个 TLS 握手承担全部延迟，其他线程阻塞，且耗时随机器从毫秒到秒级 | 基准移出关键路径：编译期开关或首次使用前的显式预热 API；至少加超时/轮数上限 |
| F-03 | 中 | `oqs_accel.c:388-401` | 失败回退契约不严格：只在 `seedbuf == NULL && !have_pubkey` 时恢复种子。若 `ossl_ml_kem_parse_private_key` 只填了 `dkenc`，调用方拿到的是"失败但状态已变"的 key，后续原生路径行为不可预测 | 失败路径显式 `ossl_ml_kem_key_reset(key)` 后再按原种子重建；把"失败不改状态"写成函数契约并用测试锁住 |
| F-04 | 中 | `oqs_accel.c:62` | 只认 `"0"` / `"off"` 两个小写字面量，`OFF`、` OFF` 都不生效；也没有"强制启用"的取值，无法在 CI 中固定路径 | 解析改为大小写不敏感 + 去空白；增加 `require` 值，取不到就报错而不是静默回退 |
| F-05 | 低 | `oqs_accel.c:409-470` | `pubenc == NULL` 且 `publen == vinfo->pubkey_bytes` 会被当作合法调用并返回成功（跳过 memcpy）。调用方少传一个指针不会被告知 | `pubenc == NULL` 且 `publen != 0` 一律 `FXO_EINVAL` 式拒绝 |
| F-06 | 低 | `oqs_accel.c:296-330` | 基准函数返回值被丢弃；`oqs_time_*` 中途失败时 key 已被 reset，注释承认这一点但没有恢复 | 基准改用临时 key 对象，失败即放弃该 op，不污染调用方的 key |
| F-07 | 低 | `oqs_accel.c:112` | 每次操作 `OQS_KEM_new` + `OQS_KEM_free`，握手路径上有两次分配；分配失败被当作"后端不可用"静默回退，无法区分"库没装"与"内存不足" | 缓存 `OQS_KEM`（`CRYPTO_ONCE` 内建，进程生命周期），失败原因区分上报 |
| F-08 | 提示 | `oqs_accel.c` 全文 | 代码对秘密的处理是合格的：`seed`/`entropy`/`ss` 均 cleanse，`sk` 用 `OPENSSL_clear_free`，`pk`/`ct` 公开数据直接 free。这一点保持 | — |

## 二、ml_kem.c 分派点

- 三处 `ERR_set_mark()/ERR_pop_to_mark()` 包裹是正确用法；成功分支 `ERR_clear_last_mark()` 时机也对（先 `clear_last_mark` 再 return）。
- 但**失败原因被完全吞掉**：无论"没有 liboqs"、"自检未通过"、"计时没过"还是"内存不足"，调用方只看到一次静默回退。排障时无法区分。建议在 `OPENSSL_OQS_ACCEL=require` 下把原因写进错误队列。

## 三、构建脚本

- `cmake/Ossl*.cmake` 共 11 处 `execute_process`，10 处带 `RESULT_VARIABLE`；`OsslPlatform.cmake:49`（`vswhere`）没有，但后面用 `if(EXISTS ...)` 兜底，可接受。
- 未发现硬编码 `T:/`、`Z:/` 或 `C:/Program Files` 的路径；未发现 `file(REMOVE_RECURSE)` 指向用户目录。
- `cmake/OsslBuild.cmake` 仅 35 行，实际编排都在 `OsslOpenSSL.cmake`（184 行）；模块命名与职责不完全对应，属可维护性问题，不是缺陷。
- `crypto/oqs_accel/build.info` 里的 `LIBS = ../../libcrypto` 在该目录没有链接目标，属于无效声明，可删。

## 四、本轮为 fxo 定的硬规矩

1. 新代码一律 `fxo_` 前缀、`ossl_` 之外自成命名空间；**不新增导出符号、不改任何现有头文件**，ABI/API 与上游逐字一致。
2. 只允许 C11 + `<stdint.h>/<stddef.h>/<stdlib.h>/<string.h>` + 平台 API；不依赖 libcrypto 内部头，保证可独立编译、可独立测试。
3. 每个入口：参数校验 → 失败返回负 `fxo_status` 且不改动输出 → 成功返回 0。分配大小先做溢出检查再分配。
4. 秘密一律 `fxo_iso_zero` 擦除；失败路径也必须擦。
5. 并发：无全局可变状态；唯一例外是 `fxo_box` 的进程能力值，用原子 CAS 发布。
6. 计时、`getenv`、随机源这类"环境相关"行为不参与任何安全判定。

## 五、新模块自查（诚实清单）

| 模块 | 已知限制 |
|---|---|
| `fxo_sha512x` | 自带一份 SHA-512 实现（已对 FIPS 180-4 向量验证），尚未切到 provider 的 `EVP_MD`；接入 libcrypto 后建议换用内部 `SHA512_*` 以复用硬件加速 |
| `fxo_big` | 只做加/减/乘/移位/小整数除法；没有大数除法与模逆，`fxo_root` 用二分 + 幂比较绕开 |
| `fxo_lap` | 32 位 lane、最多 32 lane；是**可逆线性变换**，不是密码学置换，单独使用不提供保密性 |
| `fxo_root` | 只筛到 k ≤ 64 的完美幂和 Hamming 重量；这是结构筛查，不改变底层群的困难性假设 |
| `fxo_kdf` | 索引依赖数据（内存硬性的来源），因此这一步不是常数时间；已在头文件写明 |
| `fxo_sample` | 拒绝采样是可变时间；`shuffle` 单元素上限 256 字节 |
| `fxo_random` | 自研 HMAC-SHA512 DRBG，非 SP 800-90A 认证实现；`reseed_counter` 上限 2^48 次 |
| `fxo_box` | 能力值是**进程级**的，只挡 API 误用，不构成内核边界；真正的隔离要靠 OS/虚拟化层 |
| 全部 | 目前只经 MSVC 19.52 `/W4` 与 40 个 gtest 用例验证；未跑 ASan/valgrind，未在 Linux 下编译 |

## 六、验证记录

```
build-aux/fox/run-tests.ps1        # CMake + NMake + ctest
100% tests passed, 0 tests failed out of 1   (40 gtest cases, 9 suites, 0.10s)
```

覆盖：SHA-512 三组标准向量与 100 KB 分片流式一致性、XOF 前缀一致性与域分离、tag 唯一性；大数移位/乘法/符号/十进制与字节往返、复数乘法；拉普拉斯变换 1–32 lane × 5 种 decay 的往返；完美幂识别（9/27/65536/质数/2^64+1）；KDF 确定性与输入敏感性；采样范围、置换性、去重；DRBG 确定性/分歧/重播种；盒子的能力校验、封装擦除、摘要稳定性。
