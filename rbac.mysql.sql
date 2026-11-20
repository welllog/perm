-- ========== 应用 ==========
CREATE TABLE IF NOT EXISTS auth_app (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code      VARCHAR(64)  NOT NULL,
    app_name      VARCHAR(128) NOT NULL,
    status        VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    config        TEXT         NULL,  -- JSON AppConfig（菜单模式）
    perm_uid_seq  BIGINT NOT NULL DEFAULT 0,
    revision      BIGINT UNSIGNED NOT NULL DEFAULT 1, -- 事务内递增，用于隔离全部缓存
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_app_code UNIQUE (app_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- ========== 主体类型类别 ==========
CREATE TABLE IF NOT EXISTS auth_subject_type (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code      VARCHAR(64)  NOT NULL,
    subject_type  VARCHAR(32)  NOT NULL, -- USER/ROLE
    contributor   VARCHAR(16)  NOT NULL DEFAULT 'QUALIFIED', -- QUALIFIED（可绑功能+数据）| PRINCIPAL（仅数据）
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_subject_type UNIQUE (app_code, subject_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- ========== 权限定义 ==========
CREATE TABLE IF NOT EXISTS auth_permission (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    permission_code VARCHAR(64)  NOT NULL,
    permission_name VARCHAR(128) NOT NULL,
    description     VARCHAR(512) NOT NULL DEFAULT '',
    parent_code     VARCHAR(64)  NOT NULL DEFAULT '',  -- 权限树；所有 menu_profile 可用；'' = 根
    sort_order      INT          NOT NULL DEFAULT 0,
    status          VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    perm_uid        BIGINT NOT NULL,
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_permission UNIQUE (app_code, permission_code),
    CONSTRAINT uk_perm_uid UNIQUE (app_code, perm_uid),
    KEY ix_permission_parent (app_code, parent_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS auth_permission_resource (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    permission_code VARCHAR(64)  NOT NULL,
    resource_type   VARCHAR(32)  NOT NULL,  -- API | BUTTON | FIELD | MENU
    resource_key    VARCHAR(255) NOT NULL,
    description     VARCHAR(512) NOT NULL DEFAULT '',
    meta_info       TEXT         NULL,
    status          VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_permission_resource UNIQUE (app_code, permission_code, resource_type, resource_key),
    KEY ix_permission_resource_key (app_code, resource_type, resource_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- API/BUTTON: resource_key 直接是 code 或 "METHOD path"
-- FIELD: resource_key=field_code，meta_info=FieldMeta
-- MENU:  resource_key=menu_code，meta_info=MenuMeta（仅 UNIFIED_TREE；菜单是权限资源，不建独立菜单树）

-- ========== 功能授权 ==========
CREATE TABLE IF NOT EXISTS auth_grant (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    subject         VARCHAR(255) NOT NULL,
    permission_code VARCHAR(64)  NOT NULL,
    effect          VARCHAR(16)  NOT NULL,  -- ALLOW | DENY
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_grant UNIQUE (app_code, subject, permission_code),
    KEY ix_grant_permission (app_code, permission_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- ========== 数据权限 ==========
CREATE TABLE IF NOT EXISTS auth_data_rule (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    rule_code       VARCHAR(64)  NOT NULL,
    rule_name       VARCHAR(128) NOT NULL,
    scope_type      VARCHAR(32)  NOT NULL,
    expression_type VARCHAR(16)  NOT NULL DEFAULT 'CUSTOM', -- CUSTOM/IN
    expression      TEXT         NULL,  -- 业务方解析，库不解析
    description     VARCHAR(512) NOT NULL DEFAULT '',
    status          VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_data_rule UNIQUE (app_code, rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS auth_permission_data_rule (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64) NOT NULL,
    permission_code VARCHAR(64) NOT NULL,
    rule_code       VARCHAR(64) NOT NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_permission_data_rule UNIQUE (app_code, permission_code, rule_code),
    KEY ix_permission_data_rule_rule (app_code, rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS auth_grant_data_scope (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code   VARCHAR(64)  NOT NULL,
    subject    VARCHAR(255) NOT NULL,
    rule_code  VARCHAR(64)  NOT NULL,
    scope_id   VARCHAR(128) NOT NULL,  -- '*' = 全量
    created_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_grant_data_scope UNIQUE (app_code, subject, rule_code, scope_id),
    KEY ix_grant_data_scope_rule (app_code, rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- ========== 字段权限 ==========
CREATE TABLE IF NOT EXISTS auth_grant_field_rule (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    subject         VARCHAR(255) NOT NULL,
    permission_code VARCHAR(64)  NOT NULL,
    field_code      VARCHAR(64)  NOT NULL,
    effect          VARCHAR(16)  NOT NULL, -- WRITE | READ | MASK | DENY（未配置记录 = 无权限/隐藏，不落库）
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_grant_field_rule UNIQUE (app_code, subject, permission_code, field_code),
    KEY ix_grant_field_rule_permission (app_code, permission_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- ========== RBAC ==========
CREATE TABLE IF NOT EXISTS auth_role (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code    VARCHAR(64)  NOT NULL,
    role_code   VARCHAR(64)  NOT NULL,
    role_name   VARCHAR(128) NOT NULL,
    description VARCHAR(512) NOT NULL DEFAULT '',
    status      VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_role UNIQUE (app_code, role_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS auth_user_role (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code   VARCHAR(64)  NOT NULL,
    user_id    VARCHAR(128) NOT NULL,  -- 只有 USER 能绑角色；其它实体不能绑
    role_code  VARCHAR(64)  NOT NULL,
    created_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_user_role UNIQUE (app_code, user_id, role_code),
    KEY ix_user_role_role (app_code, role_code, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- ========== 菜单（DUAL_TRACK / PERMISSION_DRIVEN） ==========
CREATE TABLE IF NOT EXISTS auth_menu (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code    VARCHAR(64)  NOT NULL,
    parent_code VARCHAR(64)  NOT NULL DEFAULT '',
    menu_code   VARCHAR(64)  NOT NULL,
    menu_name   VARCHAR(128) NOT NULL,
    menu_type   VARCHAR(32)  NOT NULL,  -- DIR | MENU
    path        VARCHAR(255) NOT NULL DEFAULT '',
    component   VARCHAR(255) NOT NULL DEFAULT '',
    icon        VARCHAR(255) NOT NULL DEFAULT '',
    sort_order  INT          NOT NULL DEFAULT 0,
    is_visible  TINYINT      NOT NULL DEFAULT 1,
    redirect    VARCHAR(255) NOT NULL DEFAULT '',
    meta        TEXT         NULL,
    status      VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_menu UNIQUE (app_code, menu_code),
    KEY ix_menu_parent (app_code, parent_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS auth_menu_grant (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code   VARCHAR(64)  NOT NULL,
    subject    VARCHAR(255) NOT NULL,
    menu_code  VARCHAR(64)  NOT NULL,
    effect     VARCHAR(16)  NOT NULL, -- ALLOW | DENY；仅 DUAL_TRACK 使用
    created_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_menu_grant UNIQUE (app_code, subject, menu_code),
    KEY ix_menu_grant_menu (app_code, menu_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS auth_menu_permission (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64) NOT NULL,
    menu_code       VARCHAR(64) NOT NULL,
    permission_code VARCHAR(64) NOT NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_menu_permission UNIQUE (app_code, menu_code, permission_code),
    KEY ix_menu_permission_permission (app_code, permission_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
-- 仅 PERMISSION_DRIVEN
