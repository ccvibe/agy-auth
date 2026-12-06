# agy-auth

`agy-auth` 是用于 Antigravity CLI（`agy`）的多账号管理与凭据同步命令行工具，直接管理本地账号仓库（`~/.agy_auth`），并在切换账号时同步系统凭据、CLI 会话及 Antigravity IDE 状态。

## 核心特性

- **多账号集中管理**：支持浏览器 OAuth 登录、通过标准输入导入 `refresh_token`，以及从本机 Antigravity 登录态或 JSON 文件导入账号。
- **多端凭据一致同步**：切号时作为整体同步系统凭据、桌面回退文件、已初始化的 `agy` CLI 会话与 `google_accounts.json`，并附带同步 Antigravity IDE 数据库。
- **安全防护与失败回滚**：切号前自动检查运行中的客户端进程与 `aicode` 授权范围；写入采用原子替换与严格权限控制，任意一步失败自动回滚到原状态。
- **实时状态核对**：通过 `agy-auth current` 逐项检查各凭据存储实际生效的账号，快速发现状态漂移。

## 环境要求与安装

### 支持平台与依赖

- **Node.js**：`>= 14`（通过 npm / npx 安装时）
- **支持平台**：macOS（x64 / ARM64）、Windows（x64）、Linux（x64 / ARM64，aarch64 glibc；不适用于 Android / Termux 或 Alpine / musl）
- **Linux 额外依赖**：切换系统凭据需安装 `secret-tool`（Debian / Ubuntu 包名为 `libsecret-tools`）并运行可用的 Secret Service

### 安装方式

通过 npm 全局安装（会自动选择当前平台和架构对应的预编译二进制包）：

```bash
npm install -g agy-auth
```

使用 `npx` 临时免安装执行：

```bash
npx agy-auth list
```

也可直接从 [GitHub Releases](https://github.com/ccvibe/agy-auth/releases) 下载对应平台的预编译 `.tar.gz` 压缩包，解压后即可运行。

## 快速开始

```bash
# 1. 添加账号（浏览器 OAuth 登录）或导入本机已有登录态
agy-auth add
# 或：agy-auth import --local

# 2. 查看已注册账号
agy-auth list

# 3. 切换激活账号（不带参数进入交互式选择）
agy-auth switch

# 4. 核对各客户端凭据存储的生效状态
agy-auth current
```

## 命令参考

### `list`（别名：`ls`）

列出所有已注册账号：

```bash
agy-auth list
```

`aicode` 列表示该账号授权是否包含 `https://www.googleapis.com/auth/aicode`：`yes`、`MISSING` 或 `?`（尚未记录，下次切号时刷新一次即可确认）。

### `add`（别名：`login`）

添加新账号，只写入 `~/.agy_auth`，不会自动切换当前账号：

```bash
# 启动本地回调服务，打开浏览器完成 Google OAuth 登录
agy-auth add

# 从标准输入读取已有 refresh_token（推荐，不会留在 shell 历史和进程列表中）
pbpaste | agy-auth add -

# 仍支持命令行参数传入，但会提示改用 `-`
agy-auth add "<refresh_token>"
```

若在 Google 授权页取消了 `aicode` 权限，命令会给出警告，该账号无法正常切换（见下文 `switch` 说明）。

### `import`

从本机已有登录态或 JSON 文件导入账号（导入不会切换当前账号）：

```bash
# 交互式选择导入来源（本机 Antigravity 或 JSON 文件）
agy-auth import

# 从本机当前 Antigravity / AGY 登录态导入（短参数 -l）
# 探测顺序：系统凭据 → CLI token / 桌面回退文件 → IDE state.vscdb
agy-auth import --local

# 从 JSON 文件导入（支持 Cockpit Tools / agy-auth 导出格式）
agy-auth import ./accounts.json
```

若批量导入中有任意条目失败，命令会返回非零退出码（已成功的条目仍会保留）。

JSON 文件支持单对象或数组，简化格式示例：

```json
[
  {
    "email": "user@gmail.com",
    "refresh_token": "1//0e...",
    "tags": ["work"],
    "notes": "optional"
  }
]
```

### `switch`（别名：`use`）

切换当前激活账号：

```bash
# 交互式选择目标账号
agy-auth switch

# 按邮箱或 ID 直接切换
agy-auth switch <account_email_or_id>

# 跳过运行中进程检测与 aicode 权限检查（谨慎使用）
agy-auth switch <account_email_or_id> --force
```

切换前会执行前置检查，任一条件不满足即中止且不改动任何客户端凭据（`--force` 可跳过前两项）：

- **无运行中的 `agy` / Antigravity IDE 进程**：运行中的会话将旧账号 Token 保存在内存中，刷新时会写回系统凭据并悄悄撤销切换；请先退出相关会话（本工具不会代为关闭进程）。
- **目标账号包含 `aicode` 授权范围**：`agy` 会让缺少该范围的账号退出登录，请使用 `agy-auth add` 重新授权。尚未记录授权范围的旧账号会在切号时额外刷新一次以确认。
- **`~/.gemini/google_accounts.json` 格式有效**：文件损坏时会中止，避免覆盖。

### `current`（别名：`whoami`）

查看当前激活账号详情，并逐项核对系统凭据、桌面回退文件、`agy` CLI 会话与 `google_accounts.json` 实际持有的账号：

```bash
agy-auth current
```

输出仅显示邮箱，不打印任何 Token；当任意存储与当前激活账号不一致时会给出警告。

### `clean`（别名：`prune`）

清空 `~/.agy_auth` 中已过期的 `access_token`，保留 `refresh_token`、`id_token` 等元数据，不修改任何客户端凭据：

```bash
agy-auth clean
```

下次切换到被清理的账号时会自动获取新的 `access_token`。

### `delete`（别名：`remove`）

仅从 `~/.agy_auth` 注册表中删除账号（客户端会保持原登录状态，直到切换到其他账号）：

```bash
agy-auth delete <account_email_or_id>
```

## 凭据同步与安全机制

### 切号同步范围

`agy-auth switch` 会将以下目标作为一个整体依次更新，最后才更新 `~/.agy_auth` 中的当前账号记录：

1. **系统凭据**（`gemini:antigravity`）：macOS Keychain、Windows Credential Manager 或 Linux Secret Service。macOS / Windows 采用原位更新而不先删除旧凭据；系统命令超时时间为 15 秒。
2. **桌面回退凭据**：`~/.gemini/jetski-standalone-oauth-token`，保留顶层 `id_token`，并写入 `agy` 1.5 使用的 `id_token_email`。
3. **CLI 会话凭据**：`~/.gemini/antigravity-cli/antigravity-oauth-token`（仅当 CLI 目录已存在时同步，不代为初始化）。
4. **Google 账号缓存**：`~/.gemini/google_accounts.json`，更新 `active`，将原账号加入 `old`、移除目标账号的历史记录并去重，同时保留其他字段。

此外，对于本机已存在的 Antigravity IDE 数据库（同时检查 `Antigravity IDE` 与 `Antigravity` 两个配置目录），会在单个 SQLite 事务中更新状态并清除过期的 `antigravity.authSync` 缓存；IDE 同步失败时仅输出警告，不影响 `agy` 切号结果。

### 回滚、权限与 Token 策略

- **失败全量回滚**：写入前会在内存中保存各目标的原始内容；任何一步失败都会将已写入内容全部恢复、保持原账号激活并返回非零退出码。若无法完全恢复（例如此前不存在系统凭据），会明确列出受影响项。
- **原子写入与权限控制**：凭据文件、账号文件与缓存均通过原子替换写入，Unix 下文件权限为 `0600`、`~/.agy_auth` 目录权限为 `0700`，不生成凭据备份文件。
- **OAuth 刷新与容错**：OAuth 登录请求 `aicode` 范围并支持增量授权；切号前对 15 分钟内即将过期的 Token 自动刷新，保留 `id_token`、`session_id` 等元数据并支持 `refresh_token` 轮换；遇到 `invalid_grant` 时会短暂退避后重试一次（已撤销或缺少所需授权范围的账号仍需重新登录）。
- **自定义 OAuth 客户端（环境变量）**：支持通过 `GOOGLE_CLIENT_ID` 与 `GOOGLE_CLIENT_SECRET` 覆盖默认 OAuth 客户端凭据。

## 开发与测试

```bash
cargo test
npm test
```

Rust 回归测试使用临时目录、模拟系统命令（`security` / `secret-tool` / `ps`）与本地 HTTP 服务，不会读写真实系统凭据，也不会访问 Google。测试通过不代表真实环境切号已验证：真实切号还依赖本机 `agy` 版本、运行中会话及账号授权范围，切号后请使用 `agy-auth current` 核对。

## 上游致谢与许可证

本工具专注于 Antigravity CLI（`agy`）的多账号切换与凭据同步，不包含桌面端、其他平台及配额/唤醒/多开功能。其部分凭据同步、OAuth 兼容、原子写入与超时控制实现参考了 [Cockpit Tools](https://github.com/jlcodes99/cockpit-tools)（由 `jlcodes99` 及贡献者维护，参考版本为 **v1.3.80**，`02498ace91832248f0c6d43f6ea3894a2514aed7`）。

为保持数据互通，`granted_scopes` 字段名与 IDE `antigravity.authSync` SecretStorage 键名与 Cockpit Tools v1.5.9 保持一致（未复制 v1.5.9 源码，也未 rebase 到 v1.5.9）；运行中客户端检测、切换回滚、`aicode` 范围校验、`google_accounts.json` 同步及 `current` 状态核对均为本项目独立实现。

参考自 Cockpit Tools 的改编部分依据 **[CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/)**（署名—非商业性使用—相同方式共享 4.0）分发，受非商业许可限制。完整的上游文件清单、改动说明与许可条款请参阅 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。本项目未经 Cockpit Tools 或其贡献者背书。
