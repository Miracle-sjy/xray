# Xray Control Plane

零外部依赖的纯 Python 标准库 Xray VLESS Reality 管理控制台，支持多独立 SOCKS5 出口分流、全凭据自动二维码生成、Xray `StatsService` 真实字节计量与计费、出口健康巡检、轻量纯 SVG 趋势可视化与安全运维闭环。

## 核心能力

- **全凭据自动二维码与多端导出**（`qr_gen.py`）
  - 纯 Python 标准库实现 ISO/IEC 18004 二维码编码（Versions 1–25，PNG + 矢量 SVG，LRU 内存缓存），新建或重命名凭据后即时可用。
  - 弹窗内置一键导出 **VLESS 链接**、**Clash / Mihomo YAML** 与 **sing-box JSON**。
- **多出口 SOCKS5 分流与健康巡检**（`credential_admin.py`）
  - 新增或修改凭据时可选填独立出口代理（支持 `IP:端口:用户名:密码`、`IP:端口` 与 `socks5://`），留空自动走默认出口，删除凭据时自动清理无用路由与出站。
  - 纯标准库 RFC 1928/1929 并发探测全部 SOCKS5 出口连通性、延迟（ms）、真实出口 IP 及归属地，后台每 10 分钟巡检并支持一键测活。
- **凭据全生命周期与零重启热更新**
  - 基于 Xray `HandlerService` + `RoutingService` 状态差分热加载与 `config.json` 持久化双写：新增、删除、暂停/恢复、轮换 UUID 及切换独立 SOCKS5 出口均**内存即时生效，Xray 进程零重启、在线连接零闪断**（结构性端口/密钥变更自动回退平滑重启）。
  - 支持设置 **备注 / 到期时间**，后台自动巡检到期凭据并无感暂停。
- **真实流量计量与按凭据计费**（`metering.py` / `management.py`）
  - 通过 Xray `StatsService` 每 30 秒自动采集真实上行/下行字节（兼容首次采集与 Xray 重启计数归零），按月度与每日维度持久化。
  - 支持自定义计费套餐、凭据绑定套餐、配额进度条与费用自动核算。
- **高性能后端与可视化**（`server.py` / `archive.py` / `analyzer.py` / `geo.py`）
  - HTTP/1.1 Keep-Alive、预压缩 Gzip、ETag `304`、SQLite 覆盖索引查询与分级 TTL 缓存、线程本地连接池与无锁异步 GeoIP。
  - 内置纯 SVG **24 小时连接趋势面积图** 与 **近 14 天每日流量柱状图**。
- **系统运维与安全中心**（`notifier.py`）
  - 宿主机 CPU/内存/磁盘、`access.db` 体积、HTTPS 证书到期倒计时。
  - 访问档案按天保留策略与分批安全清理（`incremental_vacuum`）。
  - Telegram Bot / 通用 Webhook 异常告警推送（30 分钟冷却防刷屏）。
  - 在线修改管理员密码、活跃会话管理与 Xray 配置快照一键回滚。

## 文件结构

```text
server.py             HTTPS 服务（HTTP/1.1 Keep-Alive + Gzip + ETag）、API 与后台巡检
credential_admin.py   root 权限凭据、出口分流、SOCKS5 测活与快照恢复代理（Unix Socket）
qr_gen.py             零依赖 ISO/IEC 18004 二维码编码引擎（PNG & SVG + LRU 缓存）
management.py         账户、会话、套餐、凭据流量（月度/每日）、设置与审计 SQLite
metering.py           Xray StatsService 真实字节流量采集器
archive.py            SQLite 长期访问档案、覆盖索引统计、24h 趋势与分批清理
analyzer.py           Xray 日志分析引擎
geo.py                非阻塞后台 IP 地理位置缓存解析
notifier.py           Telegram Bot / Webhook 告警分发器
provision_devices.py  VLESS Reality 配置与分享链接生成
storage_guard.py      应急磁盘空间保护脚本
admin.html            管理员控制台前端（Obsidian Control Plane）
user.html             独立普通用户工作台
login.html            统一安全登录页
operations.js         运行诊断与长期访问记录前端模块
app.css               明暗双主题设计系统与响应式样式
favicon.svg           矢量品牌图标
deploy_isolated.sh    隔离实例部署脚本（通过环境变量注入凭据与主机）
dev_server.py         本地模拟预览服务
tests/test_audit.py   零依赖全量回归与安全边界测试套件
```

## 环境变量

| 变量 | 说明 |
| :--- | :--- |
| `LOGVIEW_USER` / `LOGVIEW_PASSWORD` | 首次启动引导管理员账号（至少 10 位密码） |
| `MANAGEMENT_DB_PATH` | 管理、流量、计费、设置与审计 SQLite 路径 |
| `ACCESS_DB_PATH` | 长期访问档案 SQLite 路径 |
| `DEVICE_REGISTRY_PATH` | 凭据登记清单 `devices.json` 路径 |
| `GEO_CACHE_PATH` | IP 地理信息缓存 JSON 路径 |
| `CREDENTIAL_SOCKET_PATH` | `credential_admin.py` Unix Socket 路径 |
| `XRAY_SYSTEMD_UNIT` | 监听日志与状态的 Xray systemd 单元名 |
| `XRAY_PUBLIC_HOST` | 分享链接与二维码中使用的公网主机地址 |
| `XRAY_STATS_SERVER` | Xray `StatsService` 地址（如 `127.0.0.1:10085`） |
| `XRAY_STATS_INTERVAL_SECONDS` | 字节流量采集间隔（默认 `30` 秒） |

## 安全边界

- Web 控制台以非特权系统用户运行（`ProtectSystem=strict`、`NoNewPrivileges=true`），仅通过 root Unix Socket 执行受限的 `credential_admin.py` 操作。
- 所有出口代理密码仅保存在服务器本地 `config.json` 中，API、界面与审计日志均不返回或记录代理密码。
- 运行时配置、私钥、证书与数据库均已被 `.gitignore` 严格排除。
