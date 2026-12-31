# 真实开源硬件抓包与工业 DBC 数据集来源

- 下载日期：2026-12-31
- 成功数量：16 / 16
- 说明：以下文件全部直接拉取自公开、宽松许可证（MIT / BSD-3-Clause）开源仓库的原始硬件抓包或车规 DBC，仅用于 FrameSpec 协议引擎的真实验证与外部真值裁判（`pyubx2` / `cantools`）逐帧对拍。

| 文件名 | 上游仓库 | 许可证 | 字节数 | SHA-256 (前16位) | 原始 URL |
|---|---|---|---:|---|---|
| `pygpsdata-NAV.log` | `semuconsulting/pyubx2` | BSD-3-Clause | 2,920 | `0d2c0bf5cbf4d664…` | https://raw.githubusercontent.com/semuconsulting/pyubx2/master/tests/pygpsdata-NAV.log |
| `pygpsdata-ALL.log` | `semuconsulting/pyubx2` | BSD-3-Clause | 8,303 | `f5128bc57a3d1511…` | https://raw.githubusercontent.com/semuconsulting/pyubx2/master/tests/pygpsdata-ALL.log |
| `pygpsdata-MIXED.log` | `semuconsulting/pyubx2` | BSD-3-Clause | 37,456 | `6874d521c2dc6f5f…` | https://raw.githubusercontent.com/semuconsulting/pyubx2/master/tests/pygpsdata-MIXED.log |
| `pygpsdata-BADCK2.log` | `semuconsulting/pyubx2` | BSD-3-Clause | 2,824 | `7527e4502cd898f5…` | https://raw.githubusercontent.com/semuconsulting/pyubx2/master/tests/pygpsdata-BADCK2.log |
| `ThinkCity.dbc` | `collin80/SavvyCAN` | MIT | 274,509 | `7f1a27346dfe44ae…` | https://raw.githubusercontent.com/collin80/SavvyCAN/master/examples/ThinkCity.dbc |
| `LeafPowertrainBus.dbc` | `collin80/SavvyCAN` | MIT | 2,001 | `ab99fc2b0af350d2…` | https://raw.githubusercontent.com/collin80/SavvyCAN/master/examples/LeafPowertrainBus.dbc |
| `bms.dbc` | `collin80/SavvyCAN` | MIT | 2,383 | `674294dee1d55764…` | https://raw.githubusercontent.com/collin80/SavvyCAN/master/examples/bms.dbc |
| `candump.log` | `collin80/SavvyCAN` | MIT | 489,938 | `a70c5ef1658f03c1…` | https://raw.githubusercontent.com/collin80/SavvyCAN/master/examples/candump.log |
| `GVRET_Log.csv` | `collin80/SavvyCAN` | MIT | 700,651 | `41aac5fd9ef84ddc…` | https://raw.githubusercontent.com/collin80/SavvyCAN/master/examples/GVRET_Log.csv |
| `CarBusAnalyzer.trc` | `collin80/SavvyCAN` | MIT | 3,515 | `c5a9574fc195a4a6…` | https://raw.githubusercontent.com/collin80/SavvyCAN/master/examples/CarBusAnalyzer.trc |
| `byd_atto3.dbc` | `commaai/opendbc` | MIT | 7,897 | `536d6c2a1805b0ea…` | https://raw.githubusercontent.com/commaai/opendbc/master/opendbc/dbc/byd_atto3.dbc |
| `comma_body.dbc` | `commaai/opendbc` | MIT | 3,521 | `9040592f1138f011…` | https://raw.githubusercontent.com/commaai/opendbc/master/opendbc/dbc/comma_body.dbc |
| `bmw_e9x_e8x.dbc` | `commaai/opendbc` | MIT | 25,167 | `c238d3938e4dc461…` | https://raw.githubusercontent.com/commaai/opendbc/master/opendbc/dbc/bmw_e9x_e8x.dbc |
| `abs.dbc` | `cantools/cantools` | MIT | 14,428 | `5a6be1679a9575ea…` | https://raw.githubusercontent.com/cantools/cantools/master/tests/files/dbc/abs.dbc |
| `choices.dbc` | `cantools/cantools` | MIT | 766 | `30a760dcbd3ddf6b…` | https://raw.githubusercontent.com/cantools/cantools/master/tests/files/dbc/choices.dbc |
| `comments_hex_and_motorola_converted_from_sym.dbc` | `cantools/cantools` | MIT | 1,240 | `ad1f03cbd74e180f…` | https://raw.githubusercontent.com/cantools/cantools/master/tests/files/dbc/comments_hex_and_motorola_converted_from_sym.dbc |
