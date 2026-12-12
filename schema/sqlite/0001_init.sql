-- perm SQLite 初始化脚本

CREATE TABLE IF NOT EXISTS auth_app (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code      TEXT    NOT NULL,
    app_name      TEXT    NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'enabled',
    perm_uid_seq  INTEGER NOT NULL DEFAULT 0,
    revision      INTEGER NOT NULL DEFAULT 1,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_app_code UNIQUE (app_code)
);

CREATE TABLE IF NOT EXISTS auth_subject_type (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code      TEXT NOT NULL,
    subject_type  TEXT NOT NULL,
    contributor   TEXT NOT NULL DEFAULT 'QUALIFIED',
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_subject_type UNIQUE (app_code, subject_type)
);

CREATE TABLE IF NOT EXISTS auth_permission_group (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code    TEXT    NOT NULL,
    group_code  TEXT    NOT NULL,
    group_name  TEXT    NOT NULL,
    description TEXT    NOT NULL DEFAULT '',
    sort_order  INTEGER NOT NULL DEFAULT 0,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_permission_group UNIQUE (app_code, group_code)
);

CREATE TABLE IF NOT EXISTS auth_permission (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code        TEXT    NOT NULL,
    permission_code TEXT    NOT NULL,
    permission_name TEXT    NOT NULL,
    description     TEXT    NOT NULL DEFAULT '',
    group_code      TEXT    NOT NULL DEFAULT '',
    depends_on      TEXT    NULL,
    sort_order      INTEGER NOT NULL DEFAULT 0,
    status          TEXT    NOT NULL DEFAULT 'enabled',
    perm_uid        INTEGER NOT NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_permission UNIQUE (app_code, permission_code),
    CONSTRAINT uk_perm_uid UNIQUE (app_code, perm_uid)
);

CREATE TABLE IF NOT EXISTS auth_permission_resource (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code        TEXT NOT NULL,
    permission_code TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_key    TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    meta_info       TEXT NULL,
    status          TEXT NOT NULL DEFAULT 'enabled',
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_permission_resource UNIQUE (app_code, permission_code, resource_type, resource_key)
);
CREATE INDEX IF NOT EXISTS ix_resource_type ON auth_permission_resource (app_code, resource_type);

CREATE TABLE IF NOT EXISTS auth_grant (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code        TEXT    NOT NULL,
    subject         TEXT    NOT NULL,
    permission_code TEXT    NOT NULL,
    perm_uid        INTEGER NOT NULL,
    effect          TEXT    NOT NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_grant UNIQUE (app_code, subject, permission_code)
);
CREATE INDEX IF NOT EXISTS ix_grant_permission ON auth_grant (app_code, permission_code);
CREATE INDEX IF NOT EXISTS ix_grant_runtime ON auth_grant (app_code, subject, perm_uid, effect);

CREATE TABLE IF NOT EXISTS auth_data_rule (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code        TEXT NOT NULL,
    rule_code       TEXT NOT NULL,
    rule_name       TEXT NOT NULL,
    scope_type      TEXT NOT NULL,
    expression_type TEXT NOT NULL DEFAULT 'CUSTOM',
    expression      TEXT NULL,
    description     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'enabled',
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_data_rule UNIQUE (app_code, rule_code)
);

CREATE TABLE IF NOT EXISTS auth_permission_data_rule (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code        TEXT NOT NULL,
    permission_code TEXT NOT NULL,
    rule_code       TEXT NOT NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_permission_data_rule UNIQUE (app_code, permission_code, rule_code)
);
CREATE INDEX IF NOT EXISTS ix_perm_data_rule_rule ON auth_permission_data_rule (app_code, rule_code);

CREATE TABLE IF NOT EXISTS auth_grant_data_scope (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code   TEXT NOT NULL,
    subject    TEXT NOT NULL,
    rule_code  TEXT NOT NULL,
    scope_id   TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_grant_data_scope UNIQUE (app_code, subject, rule_code, scope_id)
);
CREATE INDEX IF NOT EXISTS ix_data_rule ON auth_grant_data_scope (app_code, rule_code);

CREATE TABLE IF NOT EXISTS auth_grant_field_rule (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code        TEXT NOT NULL,
    subject         TEXT NOT NULL,
    permission_code TEXT NOT NULL,
    field_code      TEXT NOT NULL,
    effect          TEXT NOT NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_grant_field_rule UNIQUE (app_code, subject, permission_code, field_code)
);
CREATE INDEX IF NOT EXISTS ix_field_permission ON auth_grant_field_rule (app_code, permission_code, field_code);

CREATE TABLE IF NOT EXISTS auth_role (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code    TEXT    NOT NULL,
    role_code   TEXT    NOT NULL,
    role_name   TEXT    NOT NULL,
    description TEXT    NOT NULL DEFAULT '',
    status      TEXT    NOT NULL DEFAULT 'enabled',
    is_super    INTEGER NOT NULL DEFAULT 0,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_role UNIQUE (app_code, role_code)
);

CREATE TABLE IF NOT EXISTS auth_user_role (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code   TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    role_code  TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_user_role UNIQUE (app_code, user_id, role_code)
);
CREATE INDEX IF NOT EXISTS ix_user_role_role ON auth_user_role (app_code, role_code, user_id);

CREATE TABLE IF NOT EXISTS auth_menu (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code    TEXT    NOT NULL,
    parent_code TEXT    NOT NULL DEFAULT '',
    menu_code   TEXT    NOT NULL,
    menu_name   TEXT    NOT NULL,
    sort_order  INTEGER NOT NULL DEFAULT 0,
    is_public   INTEGER NOT NULL DEFAULT 0,
    meta        TEXT    NULL,
    status      TEXT    NOT NULL DEFAULT 'enabled',
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_menu UNIQUE (app_code, menu_code)
);
CREATE INDEX IF NOT EXISTS ix_menu_parent ON auth_menu (app_code, parent_code);

CREATE TABLE IF NOT EXISTS auth_menu_permission (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code        TEXT NOT NULL,
    menu_code       TEXT NOT NULL,
    permission_code TEXT NOT NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uk_menu_permission UNIQUE (app_code, menu_code, permission_code)
);
CREATE INDEX IF NOT EXISTS ix_menu_perm_permission ON auth_menu_permission (app_code, permission_code);
