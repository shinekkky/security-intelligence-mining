# Security Intelligence Mining

安全情报关联分析与风险挖掘平台

## 产品定位

把原始网络流量、安全日志和实体信息，转化为
**标准化数据 → 行为画像 → 异常检测 → 实体关联 → 风险告警 → 结构化情报**
的一体化安全分析平台。

核心设计原则：**每一个模型结论都必须能回到具体实体、具体时间、具体行为和具体证据上。**

## 核心能力

| 能力 | 说明 | 状态 |
| --- | --- | --- |
| 数据接入与治理 | ODS/DWD 分层、12 条质量规则、两级去重、三级标签体系 | ✅ 已实现 |
| 特征工程与实体画像 | Flow / IP / 时间窗口特征、实体注册表 | 🚧 规划中 |
| 机器学习检测与风险识别 | 攻击分类、无监督异常检测、风险评分 | 🚧 规划中 |
| 关联分析与行为聚类 | 实体关系图、行为聚类、同源攻击识别 | 🚧 规划中 |
| 攻击趋势研判与智能预警 | 趋势建模、智能预警 | 🚧 规划中 |
| 安全情报分析平台 | Streamlit 看板 + FastAPI 服务 | 🚧 规划中 |

「数据接入与治理」已实现并通过 37 个单元测试验证，在 CIC-IDS2017 真实数据上跑通；其余能力为规划中。

### 已接入的真实数据

CIC-IDS2017 · MachineLearningCVE 版本 · 8 个文件 · 844 MB

| 指标 | 结果 |
| --- | ---: |
| 读取记录 | 2,830,743 |
| 标签覆盖 | 100%（15 个原始标签全部映射成功） |
| 隔离记录 | 212,810（7.52%） |
| 全局去重移除 | 95,678 |
| DWD 最终记录 | 2,522,255 |

去重后的类别分布（节选）：

| 原始标签 | 标准类别 | 记录数 |
| --- | --- | ---: |
| BENIGN | BENIGN | 2,096,377 |
| DoS Hulk | DOS | 172,849 |
| DDoS | DDOS | 128,016 |
| PortScan | PORT_SCAN | 90,819 |
| DoS GoldenEye | DOS | 10,286 |
| FTP-Patator | BRUTE_FORCE | 5,933 |
| Bot | BOTNET | 1,953 |
| Web Attack – Brute Force | WEB_ATTACK | 1,470 |
| Infiltration | INFILTRATION | 36 |
| Heartbleed | OTHER | 11 |

**重复记录是这个数据集最大的问题**：PortScan 文件内重复率 18.5%，Wednesday 10.7%，
Infiltration 10.5%，全库去重移除 10.9%。如果直接拿去训练模型，重复样本会同时出现在
训练集和测试集里，指标会虚高——这是后续建模必须按「采集日分组划分」的原因。

⚠️ 这份数据**没有源/目标 IP 和时间戳**，实体画像、时间窗口、趋势分析、
实体关联图四块能力目前不可用，需要 TrafficLabelling 版本，
详见 [docs/DATA_SETUP.md](docs/DATA_SETUP.md)。

## 技术架构

```
原始 CSV/TSV
    │  分块读取 · 文件哈希 · 编码统一
    ▼
┌─────────┐   ODS 原始层：原始列 + 来源文件 + 行号 + 确定性事件 ID
│  ODS    │   Parquet 分块存储，随时可回溯到任意一条原始记录
└────┬────┘
     │  字段映射 · 类型转换 · 标签映射 · 指纹生成
┌────▼────┐   12 条质量规则
│ 标准化   │──────────────┬──────────────────┐
└────┬────┘               ▼                  ▼
     │              DWD 标准明细        invalid_records
     │              （valid_records）    （隔离区，保留可追溯）
     │  全局指纹去重（DuckDB）
     ▼
security_events.parquet  ←── 特征工程 / 检测 / 关联分析的唯一入口
```

## 快速开始

```bash
pip install -r requirements.txt

# 1) 没有真实数据时，先跑合成数据验证管道
python scripts/generate_sample_data.py --rows 20000
python scripts/ingest_data.py --source synthetic_cicids2017 --input data/raw/synthetic

# 2) 拿到 CIC-IDS2017 后（见 docs/DATA_SETUP.md）
python scripts/inspect_dataset.py --input data/raw/cicids2017
python scripts/ingest_data.py --source cicids2017 --input data/raw/cicids2017

# 3) 测试
python -m pytest
```

产出：

| 路径 | 内容 |
| --- | --- |
| `data/processed/ods/` | ODS 原始层 |
| `data/processed/dwd/security_events.parquet` | DWD 标准明细（去重后） |
| `data/interim/invalid/` | 被隔离的问题记录 |
| `data/security.duckdb` | 接入登记 / 质量结果 / 标签字典 / 运行记录 |
| `reports/data_quality/` | 数据质量报告（Markdown + JSON） |

## 核心能力详解：数据接入与治理

### 1. 统一的安全流量结构

标准字段定义在 [`configs/schema.yaml`](configs/schema.yaml)，
包括 `event_id / source_id / event_time / src_ip / dst_ip / dst_port / protocol /
flow_duration / packet_count / byte_count / raw_label / standard_attack_type / risk_label` 等。

**关键点：字段可用性如实记录。** 不同数据集能提供的字段不同，
缺什么就在质量报告里标为不可用，下游据此降级，不做补造。
例如 CIC-IDS2017 的 `MachineLearningCSV` 版本没有 IP 和时间字段，
实体画像与时间序列分析会直接标记为不可用，而不是悄悄用 0 填充。

### 2. 三层数据分层

| 层 | 存放 | 特点 |
| --- | --- | --- |
| ODS | `data/processed/ods/` | 保留原始列，只追加来源追溯列 |
| DWD | `security_events.parquet` | 标准化、去重、打标后的明细 |
| DWS | 规划中：特征工程产出 | 实体画像、时间窗口聚合 |

### 3. 12 条数据质量规则

| 编号 | 规则 | 严重级别 | 处置 |
| --- | --- | --- | --- |
| DQ01 | 必要字段完整 | CRITICAL | 隔离 |
| DQ02 | IP 格式合法 | HIGH | 隔离 |
| DQ03 | 端口范围合法 | MEDIUM | 标记 |
| DQ04 | 协议值合法 | MEDIUM | 标记 |
| DQ05 | 时间格式合法 | CRITICAL | 隔离 |
| DQ06 | 持续时间为负 | HIGH | 隔离 |
| DQ07 | 数据包数为负 | HIGH | 隔离 |
| DQ08 | 字节数为负 | HIGH | 隔离 |
| DQ09 | 记录重复 | MEDIUM | 隔离 |
| DQ10 | 标签缺失或无法映射 | MEDIUM | 标记 |
| DQ11 | 数值异常（Inf） | LOW | 标记 |
| DQ12 | 来源完整性 | CRITICAL | 隔离 |

**两个概念要分清：**

- **隔离（quarantine）**：记录已不具备可信分析价值，进入 `invalid_records`，不进入 DWD，但保留下来供追溯。
- **标记（flag）**：记录仍然可用，但已知存在质量问题，写入 `dq_flags` 列，分析时可按需排除。

规则是**可用性感知**的：源数据没有 `src_ip` 时，DQ02 状态为 `SKIPPED`，
而不是把所有记录判为非法——缺字段是数据源的客观限制，不是数据错误。

### 4. 两级去重

| 层级 | 方法 | 解决什么 |
| --- | --- | --- |
| 文件级 | SHA256 文件哈希 | 同一份 CSV 被重复下载 / 重复放入目录 |
| 记录级 | 内容指纹（时间 + 五元组 + 流量统计量） | 跨文件重叠、重复导出 |

记录级指纹**包含** `event_time / flow_duration / packet_count / byte_count`，
因此「同一五元组在不同时间出现多次」不会被误删——那可能是真实的多次通信。

帧内重复由 DQ09 实时拦截，跨分块/跨文件的重复由 DuckDB 全局去重兜底，
两层结果都会写进质量报告。

### 5. 三级标签体系

```
一级 risk_label          BENIGN / SUSPICIOUS / MALICIOUS / UNKNOWN
二级 standard_attack_type BRUTE_FORCE / DOS / DDOS / PORT_SCAN / BOTNET / WEB_ATTACK / ...
三级 raw_label            数据集原始表述，原样保留，一个字符都不改
```

**原始标签、标准标签、模型预测标签、人工确认标签分开存储：**

```
raw_label | standard_attack_type | risk_label | predicted_attack_type | confirmed_attack_type | label_status
```

模型预测结果永远不会覆盖原始真值。这一点在接入 LLM 辅助标注或人工复核后依然成立。

CIC-IDS2017 的标签乱码（`Web Attack � Brute Force`）在映射前统一修复：
先尝试反向还原 mojibake，再剥非 ASCII 字符，最后归一化匹配。
`Web Attack – Brute Force`、`Web Attack â€“ Brute Force`、
`Web Attack \x96 Brute Force` 会映射到同一个标准标签。

## 工程结构

```
security-intelligence-mining/
├── configs/            # schema / 标签体系 / 数据源登记（唯一事实来源）
├── data/               # raw → interim → processed
├── src/
│   ├── common/         # 配置加载、日志、确定性 ID
│   ├── ingestion/      # 加载器、质量规则、接入主流程
│   ├── preprocessing/  # 清洗、标准化、去重、标签映射
│   ├── storage/        # DuckDB 客户端、表结构、数据访问
│   └── evaluation/     # 质量报告渲染
├── scripts/            # 命令行入口
├── tests/              # 单元测试 + 端到端测试
└── docs/               # 数据获取指引
```

## 设计决策记录

**为什么用 DuckDB 而不是 MySQL / Spark？**
列存 + 零部署 + 能直接读 Parquet，百万到亿级安全日志不需要先搭一套大数据平台。
表结构是通用 SQL，后续要迁 MySQL / ClickHouse 时可以整体平移。

**为什么 event_id 是确定性生成的？**
由 `source_id + 文件名 + 行号` 生成 UUIDv5。重跑同一份数据，
事件 ID 不变——告警里的证据引用才可复现。随机 UUID 做不到这一点。

**为什么单文件失败不中断整批？**
一个坏文件不应该让整批接入回滚。失败文件记为 `FAILED` 进入登记表，
其余文件正常入库，问题在运行汇总里可见。

**为什么 DQ09 只查帧内重复？**
分块读取时无法在内存里做全局判重。全局去重放在 DuckDB 里做，
用 `row_number() OVER (PARTITION BY record_fingerprint)` 而不是 `DISTINCT`，
这样能保留「保留下来的那条来自哪个文件、哪一行」。

## 已知限制

- **CIC-IDS2017 的 `MachineLearningCSV` 版本没有 IP 和时间戳**，无法支撑实体画像与关联分析。
  必须使用 `TrafficLabelling` 版本，详见 [docs/DATA_SETUP.md](docs/DATA_SETUP.md)。
- 合成数据只用于验证管道，任何模型效果结论都不能基于它。
- 当前 DWD 是单文件全量重建。数据量到千万级后应改为按日期分区增量写入。
- 标签冲突（同一批数据中同一记录被标成不同类别）尚未检测，计划在特征工程与实体画像能力中补充。

## 数据来源

- CIC-IDS2017：Sharafaldin, Lashkari, Ghorbani, *Toward Generating a New Intrusion
  Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018.
- CTU-13（规划中）：Stratosphere Laboratory, Czech Technical University.
