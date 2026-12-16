# 更新弹窗说明（update-*.json 的 notes 来源）

这个文件只服务客户端「检查更新」弹窗：`mygo build` 从这里提取 `## <版本号>`
段落写入 `update-<os>-<arch>.json` 的 `notes` 字段。GitHub Release 页面的完整
发布说明仍然来自 `CHANGELOG.md`，两者不要混写。

写法约束（弹窗是原生对话框，不渲染 Markdown）：

- 每个版本 **10 行以内**，一段导语 + 若干条一句话要点；
- 不用 `###` 小标题、表格、代码块、链接；
- 详细内容留给 `CHANGELOG.md`，结尾可提示「详细说明见 GitHub Release 页面」。

## 0.7.5

登录后界面新增可视化「端口转发」配置弹窗，支持多条本地端口转发规则热生效。

- 登录后的顶部操作栏新增「端口转发」按钮与管理弹窗
- 支持添加、启用/停用、删除多条 127.0.0.1:<本地端口> 到内网目标的 TCP 转发
- 配置持久化保存到 port-forwards.json，连接后自动启动并实时显示监听状态
- 详细说明见 GitHub Release 页面

## 0.7.4

修复本地 HTTP 代理转发带请求体的 HTTP 请求（如 Nacos 登录）时客户端闪退的问题。

- 非 CONNECT 的普通 HTTP 代理请求改用 RoundTrip 转发，消除 Hijack 后读取 Body 的 panic
- 保留 CONNECT 隧道转发能力，兼容 gRPC / HTTPS 代理
- 详细说明见 GitHub Release 页面

## 0.7.3

本地 SOCKS5/HTTP 代理支持非 VPN 目标自动直连，适配单进程 JVM/IDE 代理配置。

- 命中 VPN/NC 授权网段的流量走隧道，其余目标（如 127.0.0.1 或外网）自动直连
- 内置自环防护，禁止代理回连自身监听端口
- 适配 OpenIDEA / Spring Boot 的 -DsocksProxyHost 与 HTTP CONNECT 代理参数
- 详细说明见 GitHub Release 页面

## 0.7.2

新增 macOS 纯 Go 用户态 IPsec（NC 资源）数据面，不改系统路由即可通过本地代理访问 NC 内网。

- 纯 Go 实现 IKEv1 主模式 / 快速模式 / NAT-T / ESP 与 DPD 保活
- 自动解析网关下发的 ISAKMP-SA 与 IPSEC-SA 算法提案（支持 AES-128/192/256）
- 接入 gVisor 用户态协议栈并挂到本地 SOCKS5 (2080) / HTTP (2081) 代理
- 零 root 权限、不建虚拟网卡、不改动系统路由与代理，不与 Karing 冲突
- 详细说明见 GitHub Release 页面

## 0.7.1

同步上游 v0.7.0+ 全部更新（浅色主题、新图标、MFA、aTrust/UniVPN），并保留 macOS 本地代理与直连优化。

- 新增浅色/深色主题切换与全新矢量盾牌图标
- 支持短信/令牌/口令+证书双因子登录与 aTrust/UniVPN 协议
- 控制面直连 VPN 网关，不受本机代理环境变量影响
- 保留本地统一 SOCKS5/HTTP 代理与宽端口范围转发，不改动系统路由
- 详细说明见 GitHub Release 页面

## 0.7.0

NC/IPsec 数据面补全：Linux 桌面原生路径，无需 WSL2；并修复部分网关登录后无响应问题。

- Linux 桌面支持 NC 内网隧道：宿主机原生 strongSwan 编排，每次连接按需授权
- 异常残留可自动恢复；拒绝与系统既有 IPsec 冲突，绝不影响其他 VPN
- 修复含逗号 VSG_SESSIONID 被加引号导致登录后心跳全部超时的问题
- 修复图形验证码地址错误导致的裂图，验证码挑战在更多网关上正常弹出
- 界面按平台展示内网连接状态；详细说明见 GitHub Release 页面

## 0.6.0

新增 V5VPN NC/IPsec 数据面支持（WSL2 + strongSwan 编排）。

- 支持网关下发的 NC 资源，通过 WSL2 strongSwan 建立 IKEv1 IPsec 隧道
- 管理员身份运行时自动配置 Windows 路由，原生应用无感访问内网子网
- 新增 scripts/setup-ipsec-wsl.ps1 一键初始化 WSL2 运行环境
- 界面增加 IPsec 隧道运行状态与网段列表展示
- 修复 Windows 路由网关解析、并发登出回滚及重连会话清理

详细说明见 GitHub Release 页面。

## 0.5.0

新增网页类资源（堡垒机等端口区间资源）本地代理访问，修复双因子账号改密。

- 端口区间资源自动启用本地 CONNECT 代理，浏览器即可访问内网页面
- Windows 登录后接管系统 PAC：仅资源地址走代理，NAS/外网直连，断开即还原
- 修复「口令 + 证书」双因子账号修改密码失败（先补呈证书再改密，编码自动回退）
- 新增短信验证码、动态令牌等多因素登录与挑战模态界面
- 网关链路抖动时握手自动重试；窗口尺寸按登录/已连接/设置分别记忆
- 安全加固：PAC 地址白名单与代理隧道目标白名单，防注入与借道

详细说明见 GitHub Release 页面。

## 0.4.0

支持深信服 aTrust 零信任网关，与 V5VPN 双协议并存。

- 新增 aTrust 零信任登录、流式隧道与内网资源访问
- 新增「口令 + 证书」双因子登录（界面新标签页与 -pwd-cert 命令行）
- V5VPN 与 aTrust 界面按协议独立，启动自动进入上次使用的协议
- 口令登录编码对齐原厂（Base64 + encode=1）
- 证书登录仅支持本地 .p12/.pfx 文件，移除 Windows 系统证书库
- 测试与 mock 网关收进仓库，新增协议集成测试与 UI 端到端测试

详细说明见 GitHub Release 页面。
