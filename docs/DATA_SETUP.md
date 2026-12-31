# 数据获取指引

本项目的主数据集是 **CIC-IDS2017**，扩展数据集是 **CTU-13**。
本文说明怎么拿到它们、该选哪个版本、以及下载后怎么验证。

> 重要：先只做 CIC-IDS2017。两个数据集同时接入会让你把时间全花在字段对齐上。

---

## 一、CIC-IDS2017

### 1. 来源

- 发布方：Canadian Institute for Cybersecurity（UNB，加拿大纽芬兰纪念大学）
- 官方页面：<https://www.unb.ca/cic/datasets/ids-2017.html>
- 使用时需要引用：

  > Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani,
  > *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization"*,
  > ICISSP 2018.

  论文 PDF 一般随数据集一起提供，写 README 和报告时请引用。

页面底部提供下载链接。按官方要求填写表单 / 同意使用条款后即可获取，
不要从第三方网盘转存（内容被改过、标签被合并的情况很常见）。

### 2. 两个发行版本，必须选对

官方提供两种格式，**列结构差别很大**，直接决定后面能做什么分析：

| 版本 | 大小量级 | 是否含源/目标 IP | 是否含时间戳 | 能否做实体画像 |
| --- | --- | --- | --- | --- |
| PCAP（原始抓包） | 约 50 GB | ✅ | ✅ | ✅（但需要自己跑 CICFlowMeter 提特征） |
| CSV / TrafficLabelling | 约 1 GB | ✅ | ✅ | ✅ |
| CSV / MachineLearningCSV | 约 1 GB | ❌ | ❌ | ❌ |

CSV 压缩包里通常同时有 `MachineLearningCSV`（或 `MachineLearningCVE`）和
`TrafficLabelling`（或 `CSVs`）两个目录：

- **MachineLearningCSV**：只有 78 个流级统计量 + `Label`，没有 IP、没有时间。
  适合做纯流量分类，但**无法做实体画像、时间窗口、关联分析**——
  而这恰恰是这个项目最想体现的能力。
- **TrafficLabelling**：包含 `Flow ID, Source IP, Source Port, Destination IP,
  Destination Port, Protocol, Timestamp, ...` 以及 CICFlowMeter 的全部统计量。

**本项目选择 TrafficLabelling 版本。**

### 已经踩过的坑

本地数据目录 `IDS-2017-DATA/MachineLearningCVE/`（原始数据不入库）是 **MachineLearningCVE** 版本，
8 个 CSV 共 844 MB、79 列。已确认：没有 `Source IP`、没有 `Timestamp`、
没有 `Flow ID`，只有 `Destination Port` 一个网络层字段。

这批数据可以用来做：流量特征工程、攻击分类、无监督异常检测。
不能用来做：实体画像、时间窗口、攻击趋势、实体关联图。

要补齐，回到 UNB 页面下载 **CSV 压缩包中的另一部分**——
名字通常是 `GeneratedLabelledFlows.zip`（解压后是 `TrafficLabelling/` 目录），
里面的 CSV 比 MachineLearningCVE 版本多 7 列：
`Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp`。

下载后放进 `data/raw/cicids2017/`，跑：

```bash
python scripts/inspect_dataset.py --input data/raw/cicids2017
python scripts/ingest_data.py --source cicids2017 --input data/raw/cicids2017
```

它会作为独立数据源 `cicids2017` 接入，与现有的 `cicids2017_ml` 各自生成 DWD，
互不覆盖。两份数据不要混着做统计——一个是全量、一个是脱敏版，口径不同。

> 你下载到的压缩包目录名可能略有不同。不要凭记忆判断，
> 下载后直接跑第 4 步的检查脚本，它会告诉你每个文件到底有什么。

### 3. 目录整理

把 TrafficLabelling 目录下的 8 个 CSV 直接放进：

```
data/raw/cicids2017/
├── Monday-WorkingHours.pcap_ISCX.csv
├── Tuesday-WorkingHours.pcap_ISCX.csv
├── Wednesday-workingHours.pcap_ISCX.csv
├── Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
├── Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
├── Friday-WorkingHours-Morning.pcap_ISCX.csv
├── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
└── Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
```

文件名不需要改——加载器靠内容识别，不靠文件名。

### 4. 下载后先验证

```bash
python scripts/inspect_dataset.py --input data/raw/cicids2017
```

输出会告诉你每个文件的列数、识别出的版本、是否含 IP 与时间戳、
以及有哪些标准字段无法映射。**如果 8 个文件都显示「含 IP: False」，
说明你下的是 MachineLearningCSV 版本，需要换一个包重新下载。**

### 5. 跑接入与治理

```bash
python scripts/ingest_data.py --source cicids2017 --input data/raw/cicids2017
```

产出：

| 位置 | 内容 |
| --- | --- |
| `data/processed/ods/cicids2017/` | ODS 原始层（原始列 + 来源行号 + 事件 ID） |
| `data/processed/dwd/security_events.parquet` | DWD 标准明细（去重后） |
| `data/interim/invalid/` | 被隔离的问题记录 |
| `data/security.duckdb` | 分析库：接入登记、质量结果、标签字典 |
| `reports/data_quality/cicids2017/` | Markdown + JSON 质量报告 |

---

## 二、已知的数据坑（这些坑会直接吃掉你两天时间）

| 现象 | 原因 | 本项目怎么处理 |
| --- | --- | --- |
| 标签里出现 `Web Attack � Brute Force` | 原始文件是 Windows-1252 编码，en dash 不是 UTF-8 | 读取用 `latin-1`，标签映射先做乱码还原再匹配 |
| `Infilteration` 拼写奇怪 | 数据集本身的拼写错误，不是你的锅 | `labels.yaml` 同时收录两种拼写 |
| 读取时报 UnicodeDecodeError | 用 UTF-8 打开了 cp1252 文件 | `data_sources.yaml` 里为每个源单独配置 encoding |
| `Flow Bytes/s` 出现 Infinity | 持续时间为 0 时除零 | 清洗层把 Inf 转成 NaN，DQ11 规则记录并统计 |
| `Destination Port` 为 0 | 部分 ICMP 流量没有端口概念 | 端口规则只校验范围，不要求非零 |
| 内存爆掉 | 一次性 `read_csv` 整个文件 | 默认 20 万行分块读取 |
| 时间字段时区不明 | 数据集没给时区 | 统一按 naive 时间处理，不做时区假设 |

---

## 三、CTU-13（规划中）

- 发布方：Stratosphere Laboratory, Czech Technical University
- 官方页面：<https://www.stratosphereips.org/datasets-ctu13>
- 共 13 个场景（scenario），每个场景是一段真实的僵尸网络流量（pcap + NetFlow 的 biargus 格式）。

**先不要接。** 等 CIC-IDS2017 的六项能力跑通再回来处理它。原因：

1. CTU-13 是 pcap + argus 格式，不是现成 CSV，需要先做格式转换；
2. 它的 `Label` 是 `flow` / `background` / `from botnet` / `to botnet`，
   语义与 CIC 的攻击类型完全不同，直接套用会得到错误的标签体系；
3. 它的价值在于**跨数据集验证**和**实体关联**（同一僵尸网络控制的多台主机），
   这需要关联图分析能力先就位。

`configs/labels.yaml` 里已经预留了 `extension_label_map.ctu13`，
但默认不使用——映射错了比不映射更糟。

---

## 四、用测试数据先跑通管道

真实数据下载需要时间，可以先验证管道本身：

```bash
# 生成 CIC-IDS2017 同构的合成数据（含故意注入的数据缺陷）
python scripts/generate_sample_data.py --rows 20000

# 跑接入与治理
python scripts/ingest_data.py --source synthetic_cicids2017 --input data/raw/synthetic
```

合成数据**只能用来验证管道是否工作**，不能用来得出任何模型效果结论。
它的文件名带 `synthetic` 前缀，数据源配置里标记为 `test_only`，
报告里的每个数字都应该能追溯到这份标记。
