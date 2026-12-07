# tests/fixtures — 测试用伪造数据

规则（安全硬规则 2）：

1. 本目录**只允许**伪造数据。绝不放真实 MAC、真实密钥、真实设备名。
2. 密钥统一使用明显可辨认的伪造值，例如 `00112233445566778899AABBCCDDEEFF`。
3. MAC 使用文档化的占位地址，例如 `AA:BB:CC:DD:EE:FF`（适配器）、
   `11:22:33:44:55:66`（设备）。
4. 真实导出文件（`*.bbexp`）已被 `.gitignore` 排除，不会进入仓库。

## 当前内容

| 文件 | 说明 |
| --- | --- |
| `fake-export-v1.json` | 导出文件格式 v1 的伪造样例（结构示例，密钥为伪造值） |
| `fake-info-classic.info` | BlueZ `info` 的经典蓝牙伪造样例（含未知节与注释行） |
| `fake-info-ble.info` | BlueZ `info` 的 BLE 伪造样例（LTK / IRK / CSRK） |
