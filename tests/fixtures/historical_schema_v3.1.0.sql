-- Historical schema built from v3.1.0 git sources.
-- From v3.1.0:app/database/repository.py

                -- Cases table
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT,
                    status TEXT DEFAULT 'open',
                    severity TEXT DEFAULT 'medium',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    closed_at TIMESTAMP,
                    source TEXT DEFAULT 'ui'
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
                    capture_metrics_json TEXT,
                    session_artifacts_json TEXT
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
                    progress_percent INTEGER DEFAULT 0,
                    progress_message TEXT,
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
                CREATE INDEX IF NOT EXISTS idx_jobs_status_heartbeat ON jobs(status, heartbeat_at);
                CREATE INDEX IF NOT EXISTS idx_jobs_case ON jobs(case_id);

-- From v3.1.0:app/api/key_repository.py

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

-- From v3.1.0:app/agents/registry.py

                CREATE TABLE IF NOT EXISTS agent_state (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS agent_keys (
                    id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
                    permissions TEXT NOT NULL, cases TEXT NOT NULL, expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0, rpm INTEGER NOT NULL,
                    daily_requests INTEGER NOT NULL, daily_submissions INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_usage (
                    actor TEXT NOT NULL, bucket TEXT NOT NULL, count INTEGER NOT NULL,
                    PRIMARY KEY(actor,bucket)
                );
                CREATE TABLE IF NOT EXISTS agent_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL,
                    case_id TEXT, outcome INTEGER NOT NULL, request_id TEXT NOT NULL, at TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS agent_audit_no_update BEFORE UPDATE ON agent_audit
                    BEGIN SELECT RAISE(ABORT,'audit_is_append_only'); END;
                CREATE TRIGGER IF NOT EXISTS agent_audit_no_delete BEFORE DELETE ON agent_audit
                    BEGIN SELECT RAISE(ABORT,'audit_is_append_only'); END;
                CREATE TABLE IF NOT EXISTS agent_retries (
                    actor TEXT NOT NULL, key TEXT NOT NULL, operation TEXT NOT NULL,
                    digest TEXT NOT NULL, response TEXT NOT NULL, at TEXT NOT NULL,
                    PRIMARY KEY(actor,key)
                );
                CREATE INDEX IF NOT EXISTS idx_agent_audit_actor ON agent_audit(actor,id);

-- From v3.1.0:app/agents/evidence.py

                CREATE TABLE IF NOT EXISTS evidence_snapshots (
                    analysis_id TEXT NOT NULL, snapshot_id TEXT NOT NULL, case_id TEXT NOT NULL,
                    manifest TEXT NOT NULL, created_at TEXT NOT NULL,
                    PRIMARY KEY(analysis_id,snapshot_id)
                );
                CREATE TABLE IF NOT EXISTS evidence_records (
                    analysis_id TEXT NOT NULL, snapshot_id TEXT NOT NULL, kind TEXT NOT NULL,
                    position INTEGER NOT NULL, id TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
                    protocol TEXT, source TEXT, destination TEXT, record TEXT NOT NULL,
                    PRIMARY KEY(analysis_id,snapshot_id,kind,position), UNIQUE(analysis_id,snapshot_id,id)
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_filter
                    ON evidence_records(analysis_id,snapshot_id,kind,type,value);
                CREATE INDEX IF NOT EXISTS idx_evidence_flow
                    ON evidence_records(analysis_id,snapshot_id,kind,protocol,source,destination);
                CREATE TRIGGER IF NOT EXISTS snapshots_no_update BEFORE UPDATE ON evidence_snapshots
                    BEGIN SELECT RAISE(ABORT,'snapshot_is_immutable'); END;
                CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence_records
                    BEGIN SELECT RAISE(ABORT,'evidence_is_immutable'); END;


                    BEGIN IMMEDIATE;
                    DROP TRIGGER IF EXISTS snapshots_no_delete;
                    DROP TRIGGER IF EXISTS evidence_no_delete;
                    CREATE TRIGGER IF NOT EXISTS snapshots_no_delete_v2 BEFORE DELETE ON evidence_snapshots
                        WHEN EXISTS(SELECT 1 FROM cases WHERE id=OLD.case_id)
                        BEGIN SELECT RAISE(ABORT,'snapshot_is_immutable'); END;
                    CREATE TRIGGER IF NOT EXISTS evidence_no_delete_v2 BEFORE DELETE ON evidence_records
                        WHEN EXISTS(SELECT 1 FROM evidence_snapshots s JOIN cases c ON c.id=s.case_id
                            WHERE s.analysis_id=OLD.analysis_id AND s.snapshot_id=OLD.snapshot_id)
                        BEGIN SELECT RAISE(ABORT,'evidence_is_immutable'); END;
                    COMMIT;
