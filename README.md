# 服务器监控平台

基于 Go 开发的轻量级服务器监控系统，专门针对 Cloudflare + 反向代理（Caddy/nginx）架构设计。

## 功能特性

- **TCP 连接监控**: 监控握手成功率、SYN-ACK 重传率
- **反向代理监控**: 支持 Caddy 和 nginx，监控进程状态、端口监听、日志更新
- **异常检测**: 基于预设阈值自动检测异常
- **日志导出**: 异常时自动导出 tcpdump、日志、连接状态等
- **AI 分析**: 通过 newapi 调用 Claude API 进行智能分析
- **Telegram 告警**: 实时推送告警信息
- **Web 仪表盘**: 可视化监控界面，支持登录认证

## 快速开始

### 1. 克隆/下载项目

```bash
cd /opt
git clone <repo-url> server-monitor
cd server-monitor
```

### 2. 配置环境变量

```bash
cp .env.example .env
nano .env
```

必要配置：

- `PROXY_TYPE`: 反向代理类型 (nginx 或 caddy)
- `PROXY_LOG_PATH`: 反向代理日志目录
- `WEB_PASSWORD`: Web 界面密码

可选配置：

- `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID`: Telegram 告警
- `NEWAPI_URL` / `NEWAPI_KEY`: AI 分析

### 3. 启动服务

```bash
docker-compose up -d
```

### 4. 访问 Web 界面

打开浏览器访问 `http://your-server-ip:8080`

默认账号：admin / thefool（请在 .env 中修改）

## 监控指标

| 指标            | 阈值       | 说明                         |
| --------------- | ---------- | ---------------------------- |
| TCP 握手成功率  | < 90%      | 低于阈值触发告警             |
| TCP 重传率      | > 100/分钟 | 高重传率表示网络问题         |
| 日志更新延迟    | > 30秒     | 日志长时间无更新表示服务异常 |
| SYN_RECV 连接数 | > 50       | 大量半开连接表示握手失败     |

## 目录结构

```
/opt/server-monitor/
├── docker-compose.yml    # Docker Compose 配置
├── Dockerfile            # Docker 镜像定义
├── .env                  # 环境变量配置
├── data/
│   ├── monitor.db        # SQLite 数据库
│   ├── alerts.log        # 告警日志
│   └── exports/          # 导出的日志文件
└── scripts/
    └── install.sh        # 安装脚本
```

## 常用命令

```bash
# 查看日志
docker-compose logs -f

# 重启服务
docker-compose restart

# 停止服务
docker-compose down

# 更新服务
docker-compose pull
docker-compose up -d
```

## 告警格式

```
🚨 服务器异常告警

⏰ 时间: 2024-12-25 17:05:30

📊 异常指标:
🔴 TCP 握手成功率过低: 45.0% (阈值: 90.0%)
⚠️ nginx 日志超过 35 秒无更新 (阈值: 30 秒)

📈 关键指标:
  • TCP 握手成功率: 45.0%
  • TCP 重传率: 2717 次/分钟
  • SYN_RECV 连接: 156

🤖 AI 分析:
问题定位：TCP 三次握手失败 - 第二步（出方向）
根因分析：出站 SYN-ACK 包被丢弃...

📁 日志已导出: /data/exports/2024-12-25_170530/
```

## 注意事项

1. **权限**: Docker 容器需要 privileged 模式以运行 tcpdump
2. **网络**: 使用 host 网络模式以正确监控网络连接
3. **安全**: 请修改默认密码，建议通过反向代理添加 HTTPS

## License

MIT
