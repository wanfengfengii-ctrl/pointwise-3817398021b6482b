# cdscan — 涂布线卷验收入账与质检台闸门

本工程实现题述的 `cdscan.inspect(id, source, dial)`：流式校验卷格式与
CRC32，每满 16384 条与质检台 `Desk` 做精确暂计闸门，支持断连一次后
从原 `source` 续办、幂等重放，保证不漏计、不重计；整卷通过才把暂计
换为正式计并返回 `accepted`，任一内容缺陷返回 `rejected` 并清暂计、
保留原正式计，同台可继续收好卷。

仅使用 Python 标准库（Python 3.11），无文件/外进程/外部服务暂存。

## 运行清单 `.pointwise-runtime.json`

- `setup`：空（无依赖安装）。
- `verify`：`python3 -B -m unittest discover -s tests -t .`
  覆盖格式五类拒绝、短读、Desk 查询语义、双断连模式重连幂等、
  以及 2×2097152 全规模业务不变量；失败以非零退出。
- `demo`：`python3 -B demo.py`
  单进程双线程真实回环连接，依次送：
  1. 小好卷 id=1（档 7 × 2，次数 1）→ `accepted`；
  2. 坏 CRC 大卷 id=2（2097152 条，档 0–4095、次数 1–3 循环，
     gate 40「入账失答」断连）→ `rejected`，暂计清除、正式计保留 id=1；
  3. 好卷 id=3（同循环数据、正确 CRC，gate 96「半交接」断连）→
     重连后续办并 `accepted`，正式直方图与独立 oracle 完全一致。
  连接与夹具就绪后用 `tracemalloc` 计量两端合计峰值增量，断言 ≤ 2 MiB，
  任一检查失败进程退出码非零。

## 接口

```python
from cdscan import inspect, Desk, DeskServer

result = inspect(roll_id, source, dial)   # "accepted" | "rejected"
# source.read(n) 可短读（≤32KiB）、不可回读，b"" 即卷末
# dial() 返回阻塞流套接字；对端线程对每条连接调用 desk.serve(conn)

desk.progress(roll_id=None)
# -> (卷号, 已核条数, 暂计[4096]) 或 None；查询不推进
desk.latest(roll_id=None)
# -> (卷号, 正式计[4096]) 或 None（尚无验收卷）
```

### 卷格式

- 卷头：`CD01` + 小端 u32 条数（1–2097152），共 8 字节。
- 记录：非零 u8 次数 + 小端 u16 档（0–4095），每条 3 字节。
- 卷尾：小端 u32 CRC32，覆盖卷头与全部记录。
- 坏魔数、非法条数/次数/档、截断、坏 CRC、尾随字节均 `rejected`。

### 闸门协议（自描述二进制帧）

帧 = 大端 u32 长度 + 载荷；载荷首字节为标签。客户端在每个 16384 条
边界发送 `GATE(id, gate, verified, delta[4096], cumulative[4096])`，
Desk 应用 delta 并独立核对累计快照后回 `ACK(ok, seq=verified,
hist_crc)`；未放行不读后续内容。断连后 `dial()` 重连并重发同一闸报文，
Desk 按 gate 序号幂等去重（`gates_duplicate`）。卷末 `COMMIT` 携带
尾部 delta 与最终直方图，Desk 核对一致后把暂计换为正式计；拒绝时
客户端尽力发 `CANCEL` 清暂计。

## 目录

- `cdscan/protocol.py`：帧编解码与常量。
- `cdscan/inspector.py`：`inspect`、短读缓冲、闸门/重连状态机、CRC。
- `cdscan/desk.py`：`Desk.serve/progress/latest` 与 `DeskServer`。
- `cdscan/fixtures.py`：内存有界的流式 `RollSource`、`BytesSource`、
  全规模独立直方图 oracle。
- `demo.py`：题定场景与 tracemalloc 2 MiB 闸门。
- `tests/`：unittest 回归。
