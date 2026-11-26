# 交付说明：RPKI Cut-over Guard

日期：2026-11-26　形态：FastAPI 单实例服务 + Docker Compose 交付

本轮主题：**接入新版采集器——已解码 IPv4 BGP UPDATE 整包入口与来源化在播路由表**。
旧单条通告/撤回入口与候选授权表试算/启用守门能力全部保留。

---

## 一、实现内容

### 1. 需求对照（本轮新增/变更）

| 需求 | 实现 |
| --- | --- |
| 新 API 接收已解码 IPv4 BGP UPDATE | `POST /api/bgp/updates`（`BgpUpdateIn`），字段：`collector`、`peer`（均必填非空）、共享 `origin_asn`、`withdrawn_prefixes`、`announced_prefixes` |
| 请求带采集器和邻居标识 | 两字段必填，空串/纯空白/缺失由 Pydantic 拒绝（422） |
| 通告共用一个起源 ASN | 整包单 `origin_asn`，接受整数或 `"AS65001"`，32-bit 范围校验 |
| 不支持 Add-Path | 每个 `(collector, peer)` 对每个前缀只保留**一个**最新起源（`peer_ribs`），再次通告不同 ASN 记为 `re-originated` |
| 同一邻居每前缀只留最新起源 | 改报时该来源从旧 `(前缀, 旧ASN)` 路由摘除、挂到新 `(前缀, 新ASN)` 路由；`first_seen_at` 延续、`last_seen_at` 刷新 |
| 同包又撤回又通告同一前缀按通告处理 | 通告优先：该前缀只产生一次通告动作，撤回列表中剔除，响应 `withdrawn_prefixes` 不含它 |
| 旧单条入口仍可用，单独算一个来源 | `POST /api/bgp/announcements` 每次调用生成独立 `legacy:<uuid>` 来源；`/api/bgp/withdrawals` 只撤 legacy 来源，与 peer 来源互不串扰 |
| 按前缀+起源 ASN 去重并列出当前来源 | 路由键仍为 `(prefix, origin_asn)`；`GET /api/routes` 每条路由附 `source_count` 与 `sources[]`（kind/id/collector/peer/时间/计数） |
| 最后一个来源撤回或改报后才移除路由 | `_detach_source` 仅在来源集合为空时删除路由；来源仍在则路由保留并可查 |
| 整包有错整包拒收、在线表不变 | 全部字段校验在入锁前由 Pydantic 完成：IPv6/主机位/ASN 越界/缺标识/空包/列表内含坏前缀一律 422，无任何状态变更（有测试比对拒收前后 `/api/routes` 完全相等） |
| 只按本包涉及前缀更新，不扫描无关路由 | 应用逻辑只遍历本包前缀；响应只回本包前缀的路由快照；测试断言无关路由的时间戳与计数不被刷新 |
| 查表/试算/启用重核只能看到整包前或整包后的路由 | 所有读写共用同一把 `RLock`，整包在锁内一次完成；另有三线程并发整包测试验证不出现半应用状态 |
| 保留可启动的 Docker Compose | `Dockerfile` + `docker-compose.yml` 不变（单 worker、端口 8000、只读挂载 `./data`、healthcheck），仅代码增量 |
| 附两个邻居只有一个改报起源的 API 示例 | README 5.2 可复制 curl；`scripts/demo_updates.sh` 可一键执行；真实输出见 `demo/demo_updates_run.log` |
| 交付前核对、实测、写文档 | 35 个测试全绿、两个真实 HTTP 剧本实跑、compileall/YAML/空白检查通过，见下节 |

### 2. 关键设计

- **两类来源**：`peer`（整包入口，来源 id `peer:<collector>/<peer>`）与
  `legacy`（旧单条入口，来源 id `legacy:<uuid>`）。一条路由的 `sources`
  可同时包含两类；任何撤回路径都只摘自己那类来源。
- **peer RIB**：`peer_ribs[(collector, peer)][prefix] = PeerPrefixEntry(origin_asn, …)`，
  这是“每邻居每前缀唯一最新起源”的权威状态；路由表 `routes` 是按
  `(prefix, origin_asn)` 聚合的物化视图，随来源增删同步维护。
- **整包动作流水**：响应 `actions[]` 逐条给出
  `announced / re-originated / withdrawn` 及效果
  （`route_added / source_added / refreshed / source_removed / route_removed / no_change`），
  未知前缀的撤回是幂等 `no_change`，不影响其他来源。
- **原子性与隔离**：校验在锁外完成，变更在锁内完成；试算与启用重核仍只读
  `self.routes`，因此天然只能观察到整包前/后的一致快照，候选/启用的
  `RETRIAL_REQUIRED`、`ENABLE_BLOCKED` 语义保持不变。

### 3. 文件清单（本轮改动）

```
app/models.py          # 新增 BgpUpdateIn、CollectorId/PeerId 与空包校验
app/store.py           # 来源化路由表（SourceEntry/RouteState/peer_ribs/legacy_sources）
                       # + apply_update()；旧 announce/withdraw 改为来源语义
app/main.py            # 新增 POST /api/bgp/updates 路由与根路径入口清单
tests/test_service.py  # 18 -> 35 个测试（新增 17 个，覆盖整包全部语义与并发）
scripts/demo_updates.sh# 新增：UPDATE 整包端到端剧本（含两邻居改报）
demo/demo_updates_run.log # 新增：该剧本真实输出（16×200 + 3×预期422）
demo/demo_run.log      # 刷新：旧剧本在新代码上的真实输出（20×200 + 2×409，与改造前一致）
demo/pytest_run.log    # 刷新：35 passed 详细日志
README.md / DELIVERY.md# 文档更新
```

---

## 二、实测结果（2026-11-26，本工作区真实执行）

### 实测环境

- Linux 容器，用户 `node`（无 root、无 sudo、无系统 pip/ensurepip）。
- 系统 Python 3.11.2；用 `get-pip.py --target` 在 `/workspace/.venv/lib/site-packages`
  安装锁定依赖：fastapi 0.165.0、uvicorn 0.54.0、pydantic 2.14.4、
  httpx 0.29.0、pytest 9.2.0（与 `requirements*.txt` 版本一致）。
- **本环境没有 docker / dockerd / docker compose 插件且无法提权**，
  Compose 仅做 YAML 解析校验；服务以同一套锁定依赖用 uvicorn 实跑验证。

### 1. 自动化测试

命令：`PYTHONPATH=.venv/lib/site-packages python3 -m pytest -v`
（完整输出 `demo/pytest_run.log`）。结果：**35 passed**。

原 18 个测试在来源化重构后**未改断言全部通过**，证明旧行为兼容。新增 17 个：

- 整包通告建路由、来源字段正确、回执带现表判定
- 同邻居同前缀改报：`re-originated`、旧路由删源、新路由挂源、first_seen 延续
- 同包撤+通告同一前缀按通告处理（无撤回动作）
- 两邻居同路由：先摘一个来源路由保留（`source_removed`），最后来源撤回才
  `route_removed`
- 撤回按发送邻居隔离（未通告过的邻居撤回 = `no_change`）
- 未知撤回幂等、整包只动本包前缀（无关路由时间戳/计数不变）
- legacy 与 peer 来源并存且互不串扰（两个方向各一测）
- 整包错误 7 种坏报文全部 422 且拒收前后 `/api/routes` 字节级相等
- 整包路由进入试算与启用重核：`ENABLE_BLOCKED` → 整包撤回 → 同令牌启用成功
- 响应只含本包前缀路由；healthz 新增来源/邻居计数
- 两邻居仅一个改报的端到端场景
- 多前缀整包全生效；第二前缀非法时第一前缀也不落库（原子性）
- 三线程 ×25 轮并发整包：始终满足“每邻居每前缀至多一个起源”的不变量

### 2. 真实 HTTP 演示

- `scripts/demo_updates.sh`（全新实例）：**16 个 200 + 3 个预期 422**，
  完整输出 `demo/demo_updates_run.log`，uvicorn 日志无 error/traceback。
- `scripts/demo_requests.sh`（全新实例）：**20 个 200 + 2 个预期 409**，
  输出 `demo/demo_run.log`，与改造前基线完全一致。

关键实测数据（摘自 `demo_updates_run.log`）：

1. 两邻居通告同一 `192.0.2.0/24 AS65001` 后，查表为 **1 条路由、2 个 peer 来源**，
   `announcement_count=2`，判定 `valid`。
2. 仅邻居 `.1` 改报 `AS65099`：动作 `re-originated`，
   `peer_previous_origin_asn=65001`、`old_route_effect=source_removed`、
   `effect=route_added`；再查表：`AS65001` 路由仍在且来源只剩 `.2`，
   `AS65099` 路由出现且来源为 `.1`。
3. 同包对 `203.0.113.0/24` 又撤又通告：`summary.withdrawn=0, announced=1`，
   确认为通告语义。
4. 邻居 `.2` 撤回后 `AS65001` 路由 `route_removed`、在线表消失。
5. legacy 通告与 peer 来源聚合为 `source_count=2`；peer 撤回后 legacy 来源仍在，
   旧撤回接口再撤才清空；反向验证旧撤回接口对纯 peer 路由 `removed_count=0`。
6. IPv6 / 空包 / 缺 collector 三个坏包均 `422`，最终 healthz 计数与拒收前一致。

另在干净实例上实测试算/启用一致性：整包通告
`198.18.1.0/24 AS65099`（现表 NotFound）→ 完整候选表试算
`routes_evaluated=1, new_invalid_count=1` → 启用重核
`ENABLE_BLOCKED (routes_checked=1)` → 整包撤回 → 同一 trial 令牌启用成功，
重核 `routes_checked=0`，切到候选版本。证明试算与重核看到的都是整包生效后的
一致路由集。

### 3. 其他核对

- `python -m compileall app tests` 通过；`git diff --check` 无空白问题。
- `docker-compose.yml` 用 PyYAML 解析通过：服务名、`8000:8000`、只读挂载、
  healthcheck 字段正确；Dockerfile 仍固定 `--workers 1`。
- `/openapi.json` 实测可匿名获取，路径数 11（新增 `/api/bgp/updates`），
  `BgpUpdateIn.required = [collector, peer, origin_asn]`。
- `.venv` 在 `.gitignore`/`.dockerignore` 内，不污染交付与构建上下文。
- 改动均在工作区，**未执行 git commit**（未要求提交）。

### 4. 复核实验方式

```bash
PYTHONPATH=.venv/lib/site-packages python3 -m pytest -q          # 35 passed
.venv 等价环境启动 uvicorn 后：
bash scripts/demo_updates.sh    # 16×200 + 3×422
bash scripts/demo_requests.sh   # 20×200 + 2×409
# 有 Docker 的环境：docker compose up --build 后执行同一脚本
```

---

## 三、未完成事项 / 已知限制

1. **Docker Compose 未在本机构建实跑**：环境无 docker daemon 且无 root，
   只完成 YAML 校验；已用等价 Python 3.11 + 锁定版本依赖在 uvicorn 完整实测。
   Dockerfile 为标准 `python:3.11-slim` + `pip install`，主要风险在基础镜像/PyPI 拉取。
2. **内存单例、无持久化**：peer RIB、在播路由、候选与 trial 令牌重启即失，
   授权表回到种子文件；采集器重连/重放可恢复在播视图，跨重启持久化（SQLite/卷快照）未做。
3. **严格单实例 / 单 worker**：状态在进程内，不能水平扩展；文档、Compose、
   Dockerfile 三处均已明确 `--workers 1`。
4. **无鉴权 / TLS / 审计落盘、CORS 放开 `*`**：仅适合内网，上线前需补认证授权与 HTTPS。
5. **仅 IPv4、不支持 Add-Path**：按需求明确；IPv6 返回 422。若未来开启 Add-Path，
   需要把 peer RIB 的每前缀单值改为带 path-id 的多值结构（当前刻意不做）。
6. **UPDATE 撤回不携带 ASN 的处理口径**：撤回按该 `(collector, peer)` 已记录的
   最新起源摘除；对未知前缀/已撤回前缀的撤回记幂等 `no_change`，不影响其他来源。
7. **无 RTR/VRP 增量同步、可观测性较轻**：授权更新仍走“候选整表 → 试算 → 启用”；
   只有 `/healthz`（新增来源/邻居计数）与 uvicorn 日志，未接 Prometheus/OTel。
8. **示例均为文档网段**：RFC5737/2544 网段与 AS650xx 仅用于演示，接生产前需替换
   `data/active_table.json` 并让采集器推送真实标识。
