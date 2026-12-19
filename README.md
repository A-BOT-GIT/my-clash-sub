# Clash Verge 免费节点云端自动订阅

本仓库每 **3 小时**自动运行一次 GitHub Actions，从多个公开免费源抓取节点、用官方 **Mihomo** 内核去重校验并做真实延迟与下载测速，生成可直接导入 **Clash Verge Rev** 的配置文件。

---

## 1. 订阅地址（电脑 / 手机通用）

复制下方链接，直接粘贴到 **Clash Verge -> 订阅（Profiles）** 点击导入即可：

```text
https://raw.githubusercontent.com/A-BOT-GIT/my-clash-sub/main/dist/clash.yaml
```

- 建议在 Clash Verge 里右键该订阅 -> **编辑信息**，把 **自动更新间隔** 设为 `180` 分钟，并勾选 **通过代理更新**。
- 切到 **代理（Proxies）** 页面，选中 **`⚡ 自动选择`**，客户端会自动测速并切到最快节点。

## 2. 查看当前可用节点与测速报告

点击查看最新中文测速表：👉 [查看本次筛选节点报告 (dist/status.md)](./dist/status.md)

## 3. 常用操作说明

- **想立刻手动更新一次**：点顶部 **Actions** -> 左侧点 **自动更新 Clash Verge 免费订阅** -> 点右侧绿色 **Run workflow** 按钮，等 2~3 分钟即可更新完毕。
- **想添加自己收藏的免费源**：直接点开本仓库里的 [sources.txt](./sources.txt)，点右上角铅笔图标，每行粘贴一个订阅链接（支持 Clash YAML、Base64 订阅或公开 Telegram 频道 `https://t.me/s/频道名`）并保存即可。

## 4. 安全提醒

免费公开节点由互联网上的未知第三方提供，适合查资料、看视频、浏览网页和日常使用，**请勿在免费节点下登录网银、支付软件或传输高度敏感的个人隐私数据**。
