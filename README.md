# checkIP

Offline per-user access-log reports for systems you administer. No external API or runtime dependencies; optional city labels come from a local JSON map. Use Python 3.9+.

[中文说明](#中文说明)

```mermaid
flowchart LR
  A[Local access log] --> B[Parse and validate]
  B --> C[Match exact UID]
  D[Optional local city map] --> E[Write new reports]
  C --> E
```

```sh
python3 checkip.py --log access.log --output-dir reports
python3 checkip.py --log access.log --uid alice --output-dir alice-report
python3 -m unittest discover -s tests -v
```

Expected fields, based on the original parser (synthetic example):

```text
2026/12/29 09:00:00 tcp:192.0.2.10:12345 accepted tcp:service.example:443 email:alice@example.test
```

The report contains date/time, source IP, optional city label and destination. Source addresses may be IPv4 or bracketed IPv6; malformed records (including invalid source port ranges) and unsafe UID names are skipped. UID names that differ only by letter case are rejected before creating any reports, on every filesystem. UIDs are matched exactly before the `@`, not by searching arbitrary log text. On POSIX systems new report directories and files are owner-only. Incomplete reports created by failed writes are removed on a best-effort basis; inspect the output directory after a failure. The CLI warns with aggregate counts of unsupported or malformed nonblank records, without printing their contents. The tool refuses to overwrite an existing report or symlink; use a fresh output directory for another run.

City labels are optional. Pass `--city-map cities.json` with a local mapping such as `{"192.0.2.10": "Example City"}`. Unknown addresses are labeled `unknown`; the script never sends logs or addresses to a remote service. City data may be inaccurate and should not be used to identify a person.

Reports may contain personal data. Restrict access, retain only as needed and never commit real logs or reports. If you deployed earlier revisions with embedded API credentials, revoke/rotate them and remove them from deployed copies; deleting a credential from current source does not erase Git history.

## 中文说明

用于自己有权限管理的系统，离线解析本地访问日志并按用户 ID 输出报告，不访问外部 IP 查询服务，不需要第三方 Python 包。

- `--log`：日志路径，默认 `access.log`。
- `--uid`：精确匹配 `email:` 后、`@` 前的 ID；省略时处理全部。
- `--output-dir`：输出目录。已有报告不会被覆盖，每次用新目录；POSIX 系统上的新目录和报告仅所有者可访问。
- `--city-map`：可选本地 JSON 城市映射，缺失则显示 `unknown`。

支持 IPv4、带括号的 IPv6 和可选协议前缀；跳过不合法记录（含超范围来源端口）与危险文件名。仅大小写不同的 UID 会在写入前拒绝；失败写入尽力清理本次生成的不完整报告，失败后请检查输出目录。CLI 会在标准错误流显示跳过的不支持或格式错误的非空记录数量，不输出日志内容。城市信息仅作辅助，不可用于识别个人。真实日志和报告含敏感数据，请限制访问并勿提交到 Git。

MIT License.
