# clipguard（中文说明）

[English README](README.md)

一个**零第三方依赖、纯 Rust 标准库**编写的本地可逆隐私脱敏命令行工具。

把报错日志、`.env` 或服务器配置发给公有云大模型（ChatGPT / Gemini / Claude / DeepSeek 等）前，一键将敏感信息替换为编号占位符（`<IP_1>`、`<SECRET_1>`、`<HOME_1>`）；拿回 AI 回复后，一键本地无损还原，彻底守住隐私红线。

## 核心特点

- **零第三方依赖**：纯 Rust `std` 标准库，无任何 crates.io 外部供应链风险，编译出约 **600 KB 单文件原生二进制**，毫秒级响应。
- **结构无损 + 同项同号**：同一 IP/密钥重复出现会复用同一个 `<IP_1>`，不破坏日志拓扑关系；默认保留 `127.0.0.1` 和 `API_KEY=<SECRET_1>` 结构方便排障。
- **覆盖高频开发敏感项**：OpenAI/Anthropic/Gemini/GitHub/AWS/Stripe（含 `whsec_`）/Slack/HuggingFace/Groq/Supabase 密钥、JWT、`Bearer` 请求头、`postgres://user:pass@host` 数据库连接串密码、`.env` 文件整表脱敏、IPv4、邮箱、手机号、用户目录路径及 `--extra` 自定义敏感词。
- **本机 `0600` 隔离存储**：映射库仅存在 `~/.clipguard/session.json`（仅当前用户可读），`clipguard clear` 会覆写清零后再删除。

## 常用工作流

```bash
# 1. 复制含敏感信息的报错日志或配置，一键脱敏剪贴板
clipguard mask --clip

# 2. 放心粘贴给云端 AI，拿到回复后复制，一键还原剪贴板
clipguard unmask --clip

# 3. 脱敏整个 .env 文件（自动保留注释、NODE_ENV、PORT 等安全项）
clipguard mask --file .env.production --out .env.safe

# 4. 发送前只读体检（发现敏感项返回退出码 1，只输出打码预览）
clipguard scan --clip

# 5. 用完彻底擦除本地映射表
clipguard clear
```

## 绑定 macOS 全局快捷键（30 秒搞定）

仓库内置了带原生系统通知弹窗的快捷脚本：
- `scripts/clipguard-mask-clip.sh`（一键脱敏剪贴板并弹通知）
- `scripts/clipguard-unmask-clip.sh`（一键还原剪贴板并弹通知）

打开 macOS **「快捷指令」** → 新建快捷指令 → 添加「运行 Shell 脚本」→ 填入上述脚本路径 → 右侧勾选「作为快速操作」并绑定快捷键（如 `⌘⌥M` 脱敏、`⌘⌥U` 还原），以后发云端 AI 前按一下快捷键就行。

## License

MIT
