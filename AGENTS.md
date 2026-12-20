# Goal
为复旦账号提供无 GUI 的 DanXi MCP 服务，保留 Flutter 客户端，当前重点是 `headless` 分支的论坛和校园只读服务。

# Current State
- 当前分支 `headless`，与 `origin/headless` 同步，基于 `origin/main` 领先 7 个提交。
- 远端 Headless CI 已在提交 `77075ecb` 通过，包含 Dart 分析、服务端测试、Docker 构建和 MCP smoke test。
- 本地 Docker 守护进程当前无法解析 Docker Hub，尚未在本机重现容器构建。

# Active Work
- 真实校园 Neo 登录、2FA/CAPTCHA 和代理连通性仍需在目标 ROG 环境按 `server/README.md` 验收。
- 不把临时附件目录或凭据写入仓库。

# Build / Run / Test
```text
cd server
dart pub get
dart analyze
dart run test/forum_test.dart
dart run test/campus_test.dart
cd ..
docker compose -f compose.headless.yaml up -d --build
```
`compose.headless.yaml` 默认只绑定 `127.0.0.1:8765`，状态卷为 Docker volume `danxi-data`。部署前复制 `server/.env.example` 到 `.env` 并设置随机 token。

# Durable Lessons
- `DANXI_CAMPUS_SOCKS_PROXY` 仅用于校园服务，论坛可保持直连。不要把明文 MCP 端口暴露到公网。
- 容器健康检查只表示进程可用，不代表上游校园或论坛会话已登录。

# Docs Index
- `server/README.md`：服务部署、凭据、MCP 工具和真实账户验收边界。
- `docs/log/2026-12.md`：近期验证和变更记录。
