-- 安全情报分析库（DuckDB）逻辑表结构
-- 设计上刻意与具体分析引擎解耦：列名与类型都是通用 SQL，
-- 后续迁移到 MySQL / ClickHouse 时表结构可以整体搬走。

-- 文件级接入登记：一个文件一行，SHA256 是主键，天然支持幂等重跑
CREATE TABLE IF NOT EXISTS ingest_files (
    sha256          VARCHAR PRIMARY KEY,
    source_id       VARCHAR NOT NULL,
    file_name       VARCHAR NOT NULL,
    file_path       VARCHAR,
    size_bytes      BIGINT,
    schema_variant  VARCHAR,
    row_count       BIGINT,
    status          VARCHAR,   -- INGESTED / DUPLICATE_FILE / FAILED
    message         VARCHAR,
    ingested_at     TIMESTAMP
);

-- 数据质量检测结果：一行 = 一次检测中的一个规则
CREATE TABLE IF NOT EXISTS data_quality_results (
    source_id        VARCHAR,
    source_file      VARCHAR,
    rows_total       BIGINT,
    rows_quarantined BIGINT,
    rows_valid       BIGINT,
    rule_id          VARCHAR,
    rule_name        VARCHAR,
    description      VARCHAR,
    severity         VARCHAR,
    status           VARCHAR,   -- PASS / FAIL / SKIPPED
    violation_count  BIGINT,
    violation_rate   DOUBLE,
    sample_event_ids VARCHAR,
    note             VARCHAR,
    generated_at     TIMESTAMP
);

-- 标签字典：原始标签到标准标签的映射关系与出现次数
CREATE TABLE IF NOT EXISTS label_dictionary (
    raw_label            VARCHAR PRIMARY KEY,
    standard_attack_type VARCHAR,
    risk_label           VARCHAR,
    label_status         VARCHAR,
    event_count          BIGINT,
    updated_at           TIMESTAMP
);

-- 每次接入运行的汇总，便于回答"这批数据是什么时候、从哪来的"
CREATE TABLE IF NOT EXISTS ingestion_runs (
    run_id          VARCHAR PRIMARY KEY,
    source_id       VARCHAR,
    input_path      VARCHAR,
    started_at      TIMESTAMP,
    finished_at     TIMESTAMP,
    files_seen      INTEGER,
    files_ingested  INTEGER,
    files_skipped   INTEGER,
    files_failed    INTEGER,
    rows_read       BIGINT,
    rows_valid      BIGINT,
    rows_quarantined BIGINT,
    rows_duplicate  BIGINT,
    status          VARCHAR,
    notes           VARCHAR
);

-- 后续能力（特征工程 / 检测 / 关联 / 预警）会用到，这里先建表占位
CREATE TABLE IF NOT EXISTS entity_profiles (
    entity_id    VARCHAR PRIMARY KEY,
    entity_type  VARCHAR,
    entity_value VARCHAR,
    source_id    VARCHAR,
    first_seen   TIMESTAMP,
    last_seen    TIMESTAMP,
    data_status  VARCHAR
);

CREATE TABLE IF NOT EXISTS detection_results (
    event_id        VARCHAR,
    detection_model VARCHAR,
    anomaly_score   DOUBLE,
    is_anomaly      BOOLEAN,
    predicted_label VARCHAR,
    detection_time  TIMESTAMP
);

CREATE TABLE IF NOT EXISTS correlation_edges (
    edge_id         VARCHAR PRIMARY KEY,
    source_entity   VARCHAR,
    target_entity   VARCHAR,
    relation_type   VARCHAR,
    similarity_score DOUBLE,
    connection_count BIGINT,
    evidence_count  BIGINT,
    algorithm       VARCHAR,
    first_seen      TIMESTAMP,
    last_seen       TIMESTAMP
);

CREATE TABLE IF NOT EXISTS alert_records (
    alert_id         VARCHAR PRIMARY KEY,
    alert_type       VARCHAR,
    entity_id        VARCHAR,
    risk_level       VARCHAR,
    risk_score       DOUBLE,
    first_seen       TIMESTAMP,
    last_seen        TIMESTAMP,
    evidence_ids     VARCHAR,
    trigger_reason   VARCHAR,
    recommended_action VARCHAR,
    status           VARCHAR
);
