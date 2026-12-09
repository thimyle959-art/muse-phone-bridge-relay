# Muse Phone Bridge 中继 — Render 免费版部署

固定地址形如 `https://muse-phone-bridge-relay.onrender.com`，免费 Web Service
750 小时/月、无卡。15 分钟无入站流量会休眠，唤醒约 1 分钟；手机桥接的
WebSocket 心跳（5–10 秒）应保持服务活跃，休眠主要发生在手机离线时。

中继只转发端到端加密密文，持有 HMAC 鉴权子密钥（环境变量注入），
无法解密命令、结果或截图。

## 部署方式 A：Dashboard + GitHub（推荐）

1. 注册 Render（https://dashboard.render.com/register，可用 Google/GitHub，无卡）。
2. 把本目录（`v3/render/`）推到一个 GitHub 仓库（私有即可），
   仓库根目录放 `server.js`、`crypto.js`、`ws.js`、`package.json`、`render.yaml`。
3. Dashboard → New → Blueprint，选该仓库，Render 读取 `render.yaml`
   自动创建 free plan / Singapore / healthCheckPath=/healthz 的服务。
4. 创建时填写环境变量 `MPB_AUTH_KEY`：值为云电脑
   `~/workspace/phone-bridge/.secrets/v3/relay-auth-key` 文件内容
   （base64url）。不要把该值发到聊天或提交进仓库。
5. 部署完成后访问 `https://<服务名>.onrender.com/healthz`，
   应返回 `{"ok":true,"v":3}`。

## 部署方式 B：API Key

1. Dashboard → Account Settings → API Keys → Create API Key。
2. 把 key 存到云电脑 `.secrets/render-api-key`（chmod 600，不发聊天）。
3. 之后由助手用 Render API 创建服务（需同时提供 MPB_AUTH_KEY 环境变量），
   或用官方 CLI：`render services create` 后在 Dashboard 补环境变量。

## 切换手机到固定地址

现行连接活着时下发（45 秒连不上自动回退旧地址）：

```bash
cd ~/workspace/phone-bridge
node v3/relay/operator.js command set_relay_url '{"url":"https://muse-phone-bridge-relay.onrender.com"}'
MPB_V3_RELAY=https://muse-phone-bridge-relay.onrender.com node v3/relay/operator.js ping
MPB_V3_RELAY=https://muse-phone-bridge-relay.onrender.com node v3/scripts/selftest.js
```

确认 ping 的 `relayHost` 变为 onrender.com 且 selftest 全过后，
可停用 Pinggy 自动续期 cron。

## 注意

- 免费实例文件系统临时：暂存的 update.apk 在重启/休眠唤醒后丢失，
  自更新前重新上传即可（self-update 脚本每次都会上传）。
- 750 小时/月足够单个服务 24/7；不要再开第二个免费 Web Service 分摊额度。
- 服务名全局唯一，若 `muse-phone-bridge-relay` 被占用，改 render.yaml 的 name。
