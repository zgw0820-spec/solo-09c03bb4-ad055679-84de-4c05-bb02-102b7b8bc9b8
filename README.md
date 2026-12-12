# GSB Packer — 内核热补丁多模块并包与宿主窗预检

一个无第三方依赖的 Python 3 服务 + 单页网页：上传/选择多份 **64 位小端 x86-64 可重定位 ELF（`.o`）**，
按选择顺序对齐排入宿主的 **代码窗 / 数据窗**，仲裁符号，解算 `SHT_RELA`，并流式导出可重导入的
bundle `.o`。

## 快速开始

```bash
# 本地
python3 -m app.server            # http://127.0.0.1:8000

# Docker Compose
docker compose up --build        # http://127.0.0.1:8000

# 测试
python3 -m unittest discover -s tests -v
```

环境变量：`PORT`（默认 8000）、`HOST`（默认 0.0.0.0）、`GSB_SAMPLES_DIR`（内置样本落盘目录）。

## 网页功能

1. **宿主配置**：代码窗、数据窗的虚址区间（左闭右开，支持 `0x` 十六进制），以及宿主符号表
   （每行 `name=0xADDR`）。宿主符号须落在宿主窗内；与模块强符号同名即冲突。
2. **模块选择**：内置合法与违规样本、上传 `.o`，按序排列（↑/↓）。在用模块禁止删除（HTTP 409）。
3. **预检 Preflight**：
   - 坏的 ELF 魔数 / 非 ET_REL / 非 x86-64 / 非小端；
   - 节表越界、节头表指向 EOF 之外、断尾文件；
   - 已分配节类型不是 `SHT_PROGBITS`/`SHT_NOBITS`；
   - 字符串表缺少尾部 `\0`（节名表、符号名表）；
   - 符号索引错配（节索引越界、重定位符号索引越界、符号值越出所在节）；
   - 重定位越出目标节；
   - 每条违规都给出 **模块名、文件内字节偏移（十进制 + 十六进制）、符号与原因**。
   违规只记入报告：服务进程保持存活，现有选择顺序与宿主配置保持不变。
4. **并包规则**：
   - 局部符号按模块隔离（同名的局部符号互不相干）；
   - 强符号重名（含撞宿主强符号）→ 拒收；
   - 强盖弱；纯弱取选择顺序中的首个模块；
   - 缺失外部符号 → 报错（模块、重定位偏移、符号）。
5. **重定位**：解算 `R_X86_64_64 / PC32 / PLT32 / 32 / 32S`（`SHT_RELA`，`RELA` 含显式加数），
   显示符号虚址、`P`、重定位值与每节重定位后的 SHA-256 摘要；超窗或 32 位溢出报模块、偏移与符号。
6. **流式导出**：打包时按 256 KiB 分块从源 `.o` 读取节内容（从不在内存里拼整节），
   32 MiB 节的 RSS 增幅远低于 12 MiB。下载在独立请求线程中进行，其他请求（改配置、预检）不受影响。
7. **Bundle 重导入**：下载后的 bundle `.o` 可再选入网页校验。校验分两项独立显示：
   - **包内自洽**：逐节（按模块序号 + 节序号定位，模块与节重名也不混淆）核对虚址、
     大小、类型与重定位后 SHA-256 摘要，并核对 `.gsb.symtab` 中每个 `SHN_ABS` 符号的虚址
     （含 `SHT_NOBITS` 节的 `sh_addr` 与对应绝对符号）；任何一处不符都拒收，并标明
     **第几个模块的哪一节**；
   - **与最近一次成功预检一致**：bundle 的宿主窗、模块顺序、各节虚址与摘要须等于
     最近一次**成功**预检；其后的失败预检（如魔数错误）不会覆盖该基线。
   重导入支持原始二进制与 `multipart/form-data`，请求体流式落盘，含 32 MiB 节的包
   重导入时服务进程峰值 RSS 增幅 ≤ 12 MiB。

## Bundle 结构

满足 ET_REL / x86-64 / little-endian，`readelf` 可直接读取：

| 节 | 类型 | 内容 |
| --- | --- | --- |
| `.gsb.plan` | `SHT_PROGBITS` | JSON：宿主窗、宿主符号、模块顺序、每节 vaddr/size/region/digest |
| `.gsb.sec.<n>` | `SHT_PROGBITS` | 重定位后的节字节（流式写入） |
| `.gsb.sec.<n>` | `SHT_NOBITS` | 仅占虚址（bss） |
| `.gsb.symtab` / `.gsb.strtab` | 标准符号表 | 每节一个 `SHN_ABS` 符号 + `__host__<name>` |
| `.gsb.shstrtab` | 字符串表 | |

加数在 `r_addend` 中显式给出而非写回节内容，因此 bundle 的字节 = 源节字节叠加本次重定位结果，
校验只需重新流式计算每节 SHA-256 并比对 plan 中记录的值。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 单页 UI |
| GET | `/api/health` | 存活检查 |
| GET | `/api/modules` | 内置样本与已上传模块（含 `in_use`） |
| GET | `/api/samples` | 样本清单（含违规样本与其预期原因） |
| GET | `/api/samples/<id>/download` | 下载样本 `.o` |
| POST | `/api/upload?name=x.o` | 原始字节上传 |
| DELETE | `/api/modules/<id>` | 删除上传模块；在用 → 409 |
| POST | `/api/preflight` | JSON：`{"modules":[...], "host":{"code":[a,b],"data":[a,b],"symbols":{...}}}` |
| POST | `/api/pack` | 同上；成功后返回 bundle `.o`（`Content-Disposition: attachment`） |
| POST | `/api/bundle/verify` | multipart 或原始 bundle；返回逐节摘要/虚址比对 |

## 测试覆盖

`tests/test_gsb.py` 覆盖：坏魔数、非可放置节类型、节表越界、字符串表缺尾零、符号索引错配、
重定位越出目标节、断尾；对齐/窗口/NOBITS 布局；强/弱/宿主冲突、缺失外部符号、局部隔离；
32 位溢出与超窗定位；打包→重导入虚址与摘要一致、篡改 bundle 可检测；32 MiB 节 RSS 增幅；
HTTP 全流程（含坏包后进程仍存活、打包下载、重导入、慢下载与并发配置变更）；Docker Compose 文件存在。
