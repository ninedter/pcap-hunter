-- Historical schema built from v2.0.0 git sources.
-- From v2.0.0:app/database/repository.py

                -- Cases table
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT,
                    status TEXT DEFAULT 'open',
                    severity TEXT DEFAULT 'medium',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    closed_at TIMESTAMP
                );

                -- Analyses linked to cases
                CREATE TABLE IF NOT EXISTS analyses (
                    id TEXT PRIMARY KEY,
                    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
                    pcap_path TEXT NOT NULL,
                    pcap_hash TEXT,
                    packet_count INTEGER DEFAULT 0,
                    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    features_json TEXT,
                    osint_json TEXT,
                    report_md TEXT,
                    yara_json TEXT,
                    dns_json TEXT,
                    tls_json TEXT,
                    attack_mapping_json TEXT,
                    capture_metrics_json TEXT
                );

                -- IOCs extracted from analyses
                CREATE TABLE IF NOT EXISTS iocs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_id TEXT REFERENCES analyses(id) ON DELETE CASCADE,
                    ioc_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    context TEXT,
                    severity TEXT DEFAULT 'medium',
                    UNIQUE(analysis_id, ioc_type, value)
                );

                -- User notes
                CREATE TABLE IF NOT EXISTS notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
                    analysis_id TEXT REFERENCES analyses(id) ON DELETE CASCADE,
                    content TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP
                );

                -- Tags for organization
                CREATE TABLE IF NOT EXISTS tags (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL
                );

                CREATE TABLE IF NOT EXISTS case_tags (
                    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
                    tag_id INTEGER REFERENCES tags(id) ON DELETE CASCADE,
                    PRIMARY KEY (case_id, tag_id)
                );

                -- Jobs table for async pipeline execution
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
                    pcap_path TEXT NOT NULL,
                    options_json TEXT,
                    status TEXT NOT NULL DEFAULT 'queued',
                    progress_stage TEXT,
                    progress_done INTEGER DEFAULT 0,
                    progress_total INTEGER DEFAULT 10,
                    submitted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    started_at TIMESTAMP,
                    finished_at TIMESTAMP,
                    heartbeat_at TIMESTAMP,
                    error_code TEXT,
                    error_detail TEXT,
                    result_json BLOB
                );

                -- Indexes
                CREATE INDEX IF NOT EXISTS idx_analyses_case ON analyses(case_id);
                CREATE INDEX IF NOT EXISTS idx_iocs_analysis ON iocs(analysis_id);
                CREATE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs(ioc_type, value);
                CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id);
                CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
                CREATE INDEX IF NOT EXISTS idx_jobs_case ON jobs(case_id);

-- From v2.0.0:app/api/key_repository.py

                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    key_hash TEXT NOT NULL UNIQUE,
                    key_prefix TEXT NOT NULL,
                    name TEXT NOT NULL,
                    scope TEXT NOT NULL DEFAULT 'feed',
                    description TEXT DEFAULT '',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP,
                    revoked_at TIMESTAMP,
                    last_used_at TIMESTAMP,
                    total_requests INTEGER DEFAULT 0,
                    rate_limit_rpm INTEGER,
                    source TEXT DEFAULT 'admin'
                );

                CREATE TABLE IF NOT EXISTS api_key_usage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
                    date TEXT NOT NULL,
                    requests INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(key_id, date)
                );

                CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
                CREATE INDEX IF NOT EXISTS idx_api_key_usage_key_date ON api_key_usage(key_id, date);

-- v2.0.0 repository.py applies this ALTER after its base script.
ALTER TABLE cases ADD COLUMN source TEXT DEFAULT 'ui';
