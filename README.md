# cn-ip

为 MikroTik RouterOS 生成经过校验的中国 IPv4 地址列表。

## 安全更新流程

GitHub Actions 每天下载主源 `https://ispip.clang.cn/all_cn_cidr.txt`，并使用 [fernvenue/chn-cidr-list](https://github.com/fernvenue/chn-cidr-list) 的 `ipv4.txt` 做独立交叉校验。备用源综合 BGP/ASN 与 APNIC 数据，也按日检查更新。

只有满足以下条件才生成新文件：

- HTTP 状态、内容类型和文件大小正常；
- 每行都是规范的公开 IPv4 CIDR；
- 不含重复、重叠、IPv6、私网、保留网段或 `198.18.0.0/15`；
- 条目数在 3500–6000 之间；
- 相对上一版本的条目数变化不超过 15%，地址覆盖量变化不超过 10%；
- 主源中未被备用源覆盖的地址不超过 2%；
- 备用源中未被主源覆盖的地址不超过 25%；
- 两个地址集合的 Jaccard 相似度不低于 75%。

交叉校验按实际 IPv4 地址覆盖集合计算，不要求两个源的 CIDR 聚合方式或行数相同。

## 产物

- `cn_ip_manifest.json`：schema v2 清单，记录来源、generation、数量、覆盖量和所有分片元数据；
- `cn_ip_part_01.json` 等：每片最多 1000 条、低于 60KB，包含 generation；清单记录每片的条目数、字节数和 SHA-512；
- `all_cn_cidr_stage.rsc`：只操作 `CN_IP_STAGE` 的人工恢复/审计产物；
- `all_cn_cidr.rsc`：旧版兼容快照，迁移完成前保留，Workflow 不再自动更新它。

RouterOS 自动更新器应使用 JSON 分片作为数据，通过 HTTPS、大小、SHA-512、generation 和总数校验后自行写入 `CN_IP_STAGE`，不应 `/import` 远程 RSC。

JSON 数字统一使用普通十进制格式，例如 `0.00009`，不使用 `9e-05` 这样的科学计数法，避免 RouterOS JSON 解析兼容性问题。数字仍是 JSON 数值，不转换为字符串，也不额外四舍五入；来源交叉校验、变化阈值、分片大小和哈希校验保持不变。非有限数值（NaN / Infinity）禁止输出。

## 本地验证

```powershell
python -m unittest discover -s tests -v
python scripts/build_cn_ip.py `
  --input all_cn_cidr.txt `
  --output all_cn_cidr_stage.rsc `
  --manifest cn_ip_manifest.json `
  --previous-rsc all_cn_cidr_stage.rsc `
  --previous-rsc all_cn_cidr.rsc `
  --previous-manifest cn_ip_manifest.json `
  --source-url https://ispip.clang.cn/all_cn_cidr.txt `
  --crosscheck-input crosscheck_ipv4.txt `
  --crosscheck-source-url https://raw.githubusercontent.com/fernvenue/chn-cidr-list/master/ipv4.txt `
  --shard-directory . `
  --shard-prefix cn_ip_part_ `
  --shard-size 1000
```

## CN_IP v3 发布产物（月度不可变版本 + 直接差量）

- 每日工作流除原有 CIDR/JSON 分片外，还生成 v3 兼容产物：`all_cn_mixed.rsc`、`cn_ip_mixed_part_*.json`、`cn_ip_mixed_manifest.json`（由上游完整 CIDR 输入经相同校验生成，generation 与 `cn_ip_manifest.json` 一致）。
- 月度工作流 `Publish CN_IP monthly release`（每月 1 日 04:00 UTC，可 `workflow_dispatch` 手工触发）将当月最新已校验源发布到 `cn_ip_monthly/`：
  - `releases/<release>.json`：不可变完整 mixed 快照；
  - `deltas/<from>__to__<latest>.json`：保留窗口内每个 prior→latest 直接差量；
  - `cn_ip_monthly_manifest.json` + `cn_ip_monthly_manifest.sha512`：索引与 `<sha512> <bytes>\n` 伴生校验。
- 生产迁移基线 `migration-b8f5717b773a` 的公开输入保存在 `migration-baseline/b8f5717b773a/`。月度工作流会在首次发布后幂等植入该基线，并持续生成 baseline→最新版的直接差量。
- `routeros/` 为本地审核候选 RouterOS 脚本，不随工作流自动部署，也不会被推送到任何路由器。
- 月度历史保留当前版本与最近 6 个 prior（最多 7 个快照）；同月重复执行且 payload 相同时幂等不提交，payload 不同则拒绝。每日与月度工作流共享并发组，提交前执行 rebase，避免并发覆盖。
- 本地校验：`python scripts/verify_v3_artifacts.py --latest-root .`（每日产物）与 `python scripts/verify_v3_artifacts.py --monthly-dir cn_ip_monthly`（月度索引/伴生/快照/差量）。
