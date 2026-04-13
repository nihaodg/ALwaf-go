# 🛡️ Biubo WAF

**A Web Application Firewall that Thinks, Remembers, and Visualizes.**

Biubo WAF 是一个用 Go 语言开发的高性能 Web 应用防火墙，采用双路径检测机制（Regex 规则 + LLM 语义分析）来识别和阻断恶意流量。

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8.svg)](https://golang.org/)
[![Release](https://img.shields.io/badge/Release-v1.0.0--alpha-orange.svg)]()

---

## ✨ 功能特性

| 功能 | 说明 |
|------|------|
| 🔍 **双路径检测** | Regex 规则快速匹配 + LLM 语义深度分析 |
| 🤖 **AI 智能分析** | OpenAI GPT-4o 驱动，识别复杂攻击模式 |
| 🌍 **全球可视化** | 实时地球仪显示攻击来源和路径 |
| 🚫 **自动拦截** | 攻击请求自动阻断并加入黑名单 |
| ⏱️ **JS Challenge** | 有效防止 headless 浏览器和爬虫 |
| 📹 **会话录制** | rrweb 技术录制恶意会话用于回放分析 |
| 🔄 **黑白名单** | 灵活管理信任 IP 和封禁列表 |
| 📊 **实时统计** | 攻击类型分布、趋势分析、TOP 攻击者 |

### 支持的攻击检测

- SQL 注入
- XSS 跨站脚本
- 路径遍历
- 命令注入
- SSRF 攻击
- XXE 注入
- SSTI 模板注入
- 扫描器检测
- 账户接管攻击

---

## 🚀 快速开始

### 方式一：Docker 部署

```bash
docker run -d \
  --name biubo-waf \
  -p 8080:8080 \
  -v $(pwd)/configs:/app/configs \
  biubo-waf:latest
```

### 方式二：二进制部署

```bash
# 下载最新版本
wget https://github.com/BiuboWAF/Biubo-go/releases/latest/biubo-waf

# 添加执行权限
chmod +x biubo-waf

# 启动
./biubo-waf --config configs/config.yaml
```

### 方式三：源码构建

```bash
# 克隆仓库
git clone https://github.com/BiuboWAF/Biubo-go.git
cd Biubo-go

# 构建
go build -o biubo-waf ./cmd/server/...

# 运行
./biubo-waf --config configs/config.yaml
```

---

## 📖 完整使用教程

### 场景：保护你的 Web 应用

假设你有一个运行在 `8081` 端口的网站，你想用 WAF 保护它。

### Step 1：配置 WAF

编辑 `configs/config.yaml`：

```yaml
server:
  host: "0.0.0.0"
  port: 8080        # WAF 监听端口

proxy:
  target_url: "http://127.0.0.1:8081"  # 你的后端网站地址

llm:
  api_key: "your-openai-api-key"  # 启用 AI 分析（可选）
```

### Step 2：启动后端网站

```bash
# 示例：启动一个简单的 Python 网站
python -m http.server 8081
```

### Step 3：启动 WAF

```bash
./biubo-waf --config configs/config.yaml
```

### Step 4：通过 WAF 访问

| 地址 | 说明 |
|------|------|
| http://localhost:8080/ | 通过 WAF 访问你的网站 |
| http://localhost:8080/dashboard | 攻击监控仪表板 |
| http://localhost:8080/settings | 配置页面 |
| http://localhost:8080/health | 健康检查 |

### Step 5：测试攻击拦截

```bash
# SQL 注入测试（会被拦截返回 403）
curl "http://localhost:8080/?id=1'%20OR%20'1'='1"

# XSS 测试（会被拦截返回 403）
curl "http://localhost:8080/?name=<script>alert(1)</script>"

# 路径遍历测试（会被拦截返回 403）
curl "http://localhost:8080/?file=../../etc/passwd"

# 命令注入测试（会被拦截返回 403）
curl "http://localhost:8080/?cmd=;cat%20/etc/passwd"
```

---

## ⚙️ 配置说明

### 基础配置 - configs/config.yaml

```yaml
server:
  host: "0.0.0.0"
  port: 8080

waf:
  cache_ttl: 300           # 检测结果缓存 TTL（秒）
  cache_gc_interval: 60     # 缓存垃圾回收间隔（秒）
  session_timeout: 3600      # 会话超时时间（秒）
  session_gc_interval: 300   # 会话垃圾回收间隔（秒）
  log_retention_days: 7     # 日志保留天数
  log_auto_delete: true      # 自动删除过期日志

llm:
  api_key: ""               # OpenAI API Key（留空则禁用 LLM 分析）
  api_url: "https://api.openai.com/v1/chat/completions"
  model: "gpt-4o"           # 使用的模型：gpt-4o, gpt-4-turbo, gpt-4, gpt-3.5-turbo
  timeout: 30               # LLM 调用超时（秒）

storage:
  db_root: "./data"         # 数据存储目录
  template_root: "./templates"
  page_root: "./page"

security:
  challenge_secret: "your-secret-key"  # JS Challenge 密钥
  cors_origins:
    - "*"                  # 允许的 CORS 源
  host_forward: false      # 是否传递原始 Host 头

dashboard:
  path: "/dashboard"

proxy:
  target_url: "http://127.0.0.1:8081"  # 后端服务器地址
```

### 通过 Web 界面配置

访问 http://localhost:8080/settings 进入配置页面：

- **AI Analysis**：配置 OpenAI API Key 和模型
- **Protection Settings**：修改 Challenge Secret
- **Backend Server**：修改后端服务器地址

---

## 🤖 AI 分析配置

### 为什么需要 AI 分析？

LLM 分析是 Regex 规则的重要补充，能够：

1. **识别混淆攻击** - 检测经过编码、混淆的恶意 Payload
2. **分析攻击链** - 发现多个请求之间的关联攻击模式
3. **减少误报** - 更智能地判断正常请求和攻击
4. **发现未知威胁** - 识别新型攻击和 0day 利用

### 配置步骤

1. 获取 OpenAI API Key：https://platform.openai.com/api-keys
2. 打开 http://localhost:8080/settings
3. 输入 API Key，选择模型（推荐 GPT-4o）
4. 点击 Save Settings 保存
5. 点击 Test Connection 测试连接

---

## 📊 仪表板功能

访问 http://localhost:8080/dashboard 查看：

### 🌍 全球攻击可视化

- 3D 地球仪实时显示攻击来源
- 攻击路径弧线显示攻击流向
- 点击攻击点查看详细信息

### 📈 攻击统计

- 总请求数 / 拦截数
- 攻击类型分布饼图
- 小时级趋势图

### 📋 访问日志

- 实时请求记录
- 按类型/时间/国家筛选
- 查看详细请求信息

### 🚫 IP 管理

- 查看当前黑名单
- 添加/移除白名单
- 手动封禁/解封 IP

---

## 🔌 API 接口

### 健康检查

```bash
curl http://localhost:8080/health
# {"service":"biubo-waf","status":"healthy"}
```

### 获取配置

```bash
curl http://localhost:8080/config
```

### 仪表板数据

```bash
# 攻击统计
curl http://localhost:8080/dashboard/stats

# 访问日志
curl http://localhost:8080/dashboard/logs
```

### Info 接口

| 接口 | 说明 |
|------|------|
| `GET /info/biubo/location` | WAF 服务器位置 |
| `GET /info/biubo/search` | 搜索攻击日志 |
| `GET /info/biubo/log?date=YYYY-MM-DD` | 获取指定日期日志 |
| `GET /info/biubo/waf` | WAF 配置信息 |
| `GET /info/biubo/blacklist` | 获取黑名单 |
| `GET /info/biubo/whitelist` | 获取白名单 |
| `GET /info/biubo/system` | 系统信息 |

### 管理接口

| 接口 | 方法 | 说明 |
|------|------|------|
| `/info/biubo/ban` | GET | 封禁 IP |
| `/info/biubo/unban` | GET | 解封 IP |
| `/info/biubo/add_whitelist` | GET | 添加白名单 |
| `/info/biubo/remove_whitelist` | GET | 移除白名单 |

---

## 🏗️ 架构设计

```
                    ┌─────────────────────────────────────┐
                    │           Biubo WAF                 │
                    │                                    │
  Client Request ──►│  ┌─────────┐    ┌──────────────┐  │
                    │  │   JS    │    │  WAF Engine   │  │
                    │  │Challenge│    │              │  │
                    │  └────┬────┘    │ ┌──────────┐  │  │
                    │       │          │ │  Regex   │  │  │
                    │       │          │ │  Rules  │  │  │
                    │       │          │ └────┬─────┘  │  │
                    │       │          │      │         │  │
                    │       │          │ ┌─────▼─────┐  │  │
                    │       │          │ │    LLM    │  │  │
                    │       │          │ │ Analysis  │  │  │
                    │       │          │ └───────────┘  │  │
                    │       │          └──────────────┘  │
                    │       │                   │        │
                    └───────▼───────────────────▼────────┘
                                │                   │
                                │ Normal            │ Attack
                                ▼                   ▼
                    ┌───────────────┐       ┌───────────────┐
                    │   Backend     │       │   Blocked     │
                    │   Server      │       │   403 Error   │
                    └───────────────┘       └───────────────┘
```

### 核心模块

| 模块 | 路径 | 说明 |
|------|------|------|
| WAF Engine | `internal/core/engine/` | 双路径检测引擎 |
| Security | `internal/core/security/` | JS Challenge、限流 |
| Session | `internal/core/session/` | 会话管理、日志 |
| Proxy | `internal/proxy/` | HTTP 请求转发 |
| LLM | `internal/llm/` | OpenAI API 集成 |
| Storage | `internal/storage/` | Msgpack 持久化 |
| API | `internal/api/` | HTTP 接口 |

---

## 📁 项目结构

```
biubo-waf/
├── cmd/
│   └── server/
│       └── main.go           # 程序入口
├── configs/
│   └── config.yaml           # 配置文件
├── internal/
│   ├── api/
│   │   ├── app.go           # 应用创建
│   │   ├── handlers/        # HTTP 处理器
│   │   └── middleware/      # 中间件
│   ├── config/
│   │   └── settings.go     # 配置管理
│   ├── core/
│   │   ├── engine/         # WAF 检测引擎
│   │   ├── security/       # 安全模块
│   │   └── session/        # 会话管理
│   ├── proxy/
│   │   └── forwarder.go     # 请求转发
│   ├── llm/
│   │   └── client.go        # LLM 客户端
│   ├── storage/
│   │   ├── database.go      # 数据库
│   │   └── manager.go       # 存储管理
│   ├── analytics/
│   │   └── aggregator.go    # 数据分析
│   └── utils/               # 工具函数
├── page/                     # HTML 页面
├── templates/                # 模板文件
├── assets/                   # 静态资源
├── go.mod
└── README.md
```

---

## 🔒 安全说明

- 建议修改 `challenge_secret` 为随机字符串
- 生产环境请设置强密码的 API Key
- 定期查看和清理黑名单
- 建议配合 HTTPS 使用

---

## 🐛 故障排除

### Q: 启动失败，显示端口被占用

```bash
# 检查端口占用
lsof -i :8080

# 使用其他端口
./biubo-waf --port 8081
```

### Q: LLM 连接失败

1. 确认 API Key 正确
2. 检查网络能否访问 OpenAI
3. 查看日志：`./biubo-waf 2>&1 | tee waf.log`

### Q: 仪表板无法加载

1. 确认 `page/` 和 `templates/` 目录存在
2. 检查 `config.yaml` 中 `page_root` 和 `template_root` 路径

---

## 📝 License

MIT License - 详见 [LICENSE](LICENSE) 文件。

---

## 🙏 致谢

- 原 Python 版本：[Biubo WAF](https://github.com/BiuboWAF/Biubo)
- 地球仪组件：[globe.gl](https://github.com/hughsk/globe.gl)
- 会话录制：[rrweb](https://github.com/rrweb-io/rrweb)

---

<p align="center">
  Built with ❤️ for a more secure, intelligent web.<br>
  <a href="https://github.com/BiuboWAF">GitHub</a> | <a href="https://github.com/BiuboWAF/Biubo-go/releases">Releases</a>
</p>
