-- Cybersecurity Incident Log - database schema (SQLite syntax)
-- Covers 4 functions: login + roles, log incident, classify incident, assign + update status
PRAGMA foreign_keys = ON;

-- Function 1: Log in with roles (CLI-19, CLI-21)
CREATE TABLE users (
    user_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT    NOT NULL,
    email          TEXT    NOT NULL UNIQUE,
    password_hash  TEXT    NOT NULL,
    role           TEXT    NOT NULL CHECK (role IN ('admin', 'analyst', 'manager')),
    is_active      INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at     TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Function 3: Classify incident (CLI-15, CLI-16)
CREATE TABLE categories (
    category_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT    NOT NULL UNIQUE
);

CREATE TABLE severity_levels (
    severity_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name                    TEXT    NOT NULL UNIQUE,
    rank                    INTEGER NOT NULL UNIQUE,
    response_deadline_hours INTEGER NOT NULL CHECK (response_deadline_hours > 0)
);

-- Function 2: Log incident (CLI-9, CLI-10, CLI-13)
CREATE TABLE assets (
    asset_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT    NOT NULL,
    type           TEXT    NOT NULL,
    owner          TEXT
);

CREATE TABLE incidents (
    incident_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    title            TEXT    NOT NULL,
    description      TEXT    NOT NULL,
    date_detected    TEXT    NOT NULL,
    detection_method TEXT,
    source           TEXT,
    status           TEXT    NOT NULL DEFAULT 'New'
                     CHECK (status IN ('New', 'Investigating', 'Contained', 'Resolved', 'Closed')),
    category_id      INTEGER REFERENCES categories(category_id),     -- set when classified
    severity_id      INTEGER REFERENCES severity_levels(severity_id), -- set when classified
    reported_by      INTEGER NOT NULL REFERENCES users(user_id),
    assigned_to      INTEGER REFERENCES users(user_id),               -- Function 4
    created_at       TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at       TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE incident_assets (
    incident_id    INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    asset_id       INTEGER NOT NULL REFERENCES assets(asset_id),
    PRIMARY KEY (incident_id, asset_id)
);

-- Function 4: Assign incident + update status (CLI-23, CLI-24)
CREATE TABLE status_history (
    history_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id    INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    old_status     TEXT,
    new_status     TEXT    NOT NULL
                   CHECK (new_status IN ('New', 'Investigating', 'Contained', 'Resolved', 'Closed')),
    changed_by     INTEGER NOT NULL REFERENCES users(user_id),
    changed_at     TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX idx_incidents_status   ON incidents(status);
CREATE INDEX idx_incidents_assigned ON incidents(assigned_to);
CREATE INDEX idx_incidents_severity ON incidents(severity_id);
CREATE INDEX idx_history_incident   ON status_history(incident_id);

-- Starting data for the dropdowns (deadline hours are example values)
INSERT INTO categories (name) VALUES ('Phishing'), ('Malware'), ('Data Breach'), ('Denial of Service');
INSERT INTO severity_levels (name, rank, response_deadline_hours) VALUES
    ('Low', 1, 72), ('Medium', 2, 24), ('High', 3, 8), ('Critical', 4, 1);
