-- perm MySQL 8.4+ 空库初始化脚本（InnoDB，utf8mb4_bin 区分大小写）
-- 设计取舍（Intentional Trade-off）：全表使用 utf8mb4_bin（PAD SPACE），未采用 MySQL 8.0+ 的 utf8mb4_0900_bin（NO PAD）。
-- 理由：保持 MySQL 家族 DDL 可执行（MariaDB 无 utf8mb4_0900_bin 名称，其等价为 utf8mb4_nopad_bin）。
-- 适用前提：参与比较的业务标识符在入口已拒绝首尾空白（validateIdentifier / Subject.Valid / validateScopeID / API 资源键校验）；
-- 否则 'x' 与 'x ' 在本库中视为相同，而 PostgreSQL / SQLite 视为不同。

CREATE TABLE IF NOT EXISTS auth_app (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code      VARCHAR(64)  NOT NULL,
    app_name      VARCHAR(128) NOT NULL,
    status        VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    perm_uid_seq  BIGINT       NOT NULL DEFAULT 0,
    revision      BIGINT UNSIGNED NOT NULL DEFAULT 1,
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_app_code UNIQUE (app_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='应用主表';

CREATE TABLE IF NOT EXISTS auth_subject_type (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code      VARCHAR(64)  NOT NULL,
    subject_type  VARCHAR(32)  NOT NULL,
    contributor   VARCHAR(16)  NOT NULL DEFAULT 'QUALIFIED',
    created_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at    DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_subject_type UNIQUE (app_code, subject_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='主体类型配置表';

CREATE TABLE IF NOT EXISTS auth_permission_group (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code    VARCHAR(64)  NOT NULL,
    group_code  VARCHAR(64)  NOT NULL,
    group_name  VARCHAR(128) NOT NULL,
    description VARCHAR(512) NOT NULL DEFAULT '',
    sort_order  INT          NOT NULL DEFAULT 0,
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_permission_group UNIQUE (app_code, group_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='功能权限分组表';

CREATE TABLE IF NOT EXISTS auth_permission (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    permission_code VARCHAR(64)  NOT NULL,
    permission_name VARCHAR(128) NOT NULL,
    description     VARCHAR(512) NOT NULL DEFAULT '',
    group_code      VARCHAR(64)  NOT NULL DEFAULT '',
    depends_on      TEXT         NULL,
    sort_order      INT          NOT NULL DEFAULT 0,
    status          VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    perm_uid        BIGINT       NOT NULL,
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_permission UNIQUE (app_code, permission_code),
    CONSTRAINT uk_perm_uid UNIQUE (app_code, perm_uid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='功能权限表';

CREATE TABLE IF NOT EXISTS auth_permission_resource (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    permission_code VARCHAR(64)  NOT NULL,
    resource_type   VARCHAR(32)  NOT NULL,
    resource_key    VARCHAR(255) NOT NULL,
    description     VARCHAR(512) NOT NULL DEFAULT '',
    meta_info       TEXT         NULL,
    status          VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_permission_resource UNIQUE (app_code, permission_code, resource_type, resource_key),
    KEY ix_resource_type (app_code, resource_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='权限附属资源表';

CREATE TABLE IF NOT EXISTS auth_grant (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    subject         VARCHAR(255) NOT NULL,
    permission_code VARCHAR(64)  NOT NULL,
    perm_uid        BIGINT       NOT NULL,
    effect          VARCHAR(16)  NOT NULL,
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_grant UNIQUE (app_code, subject, permission_code),
    KEY ix_grant_permission (app_code, permission_code),
    KEY ix_grant_runtime (app_code, subject, perm_uid, effect)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='主体功能授权表';

CREATE TABLE IF NOT EXISTS auth_data_rule (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    rule_code       VARCHAR(64)  NOT NULL,
    rule_name       VARCHAR(128) NOT NULL,
    scope_type      VARCHAR(32)  NOT NULL,
    expression_type VARCHAR(16)  NOT NULL DEFAULT 'CUSTOM',
    expression      TEXT         NULL,
    description     VARCHAR(512) NOT NULL DEFAULT '',
    status          VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_data_rule UNIQUE (app_code, rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='数据权限规则定义表';

CREATE TABLE IF NOT EXISTS auth_permission_data_rule (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64) NOT NULL,
    permission_code VARCHAR(64) NOT NULL,
    rule_code       VARCHAR(64) NOT NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_permission_data_rule UNIQUE (app_code, permission_code, rule_code),
    KEY ix_perm_data_rule_rule (app_code, rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='功能权限与数据规则绑定表';

CREATE TABLE IF NOT EXISTS auth_grant_data_scope (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code   VARCHAR(64)  NOT NULL,
    subject    VARCHAR(255) NOT NULL,
    rule_code  VARCHAR(64)  NOT NULL,
    scope_id   VARCHAR(128) NOT NULL,
    created_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_grant_data_scope UNIQUE (app_code, subject, rule_code, scope_id),
    KEY ix_data_rule (app_code, rule_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='主体数据范围授权表';

CREATE TABLE IF NOT EXISTS auth_grant_field_rule (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64)  NOT NULL,
    subject         VARCHAR(255) NOT NULL,
    permission_code VARCHAR(64)  NOT NULL,
    field_code      VARCHAR(64)  NOT NULL,
    effect          VARCHAR(16)  NOT NULL,
    created_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_grant_field_rule UNIQUE (app_code, subject, permission_code, field_code),
    KEY ix_field_permission (app_code, permission_code, field_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='主体字段权限授权表';

CREATE TABLE IF NOT EXISTS auth_role (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code    VARCHAR(64)  NOT NULL,
    role_code   VARCHAR(64)  NOT NULL,
    role_name   VARCHAR(128) NOT NULL,
    description VARCHAR(512) NOT NULL DEFAULT '',
    status      VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    is_super    TINYINT(1)   NOT NULL DEFAULT 0,
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_role UNIQUE (app_code, role_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='角色定义表';

CREATE TABLE IF NOT EXISTS auth_user_role (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code   VARCHAR(64)  NOT NULL,
    user_id    VARCHAR(128) NOT NULL,
    role_code  VARCHAR(64)  NOT NULL,
    created_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_user_role UNIQUE (app_code, user_id, role_code),
    KEY ix_user_role_role (app_code, role_code, user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='用户角色绑定表';

CREATE TABLE IF NOT EXISTS auth_menu (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code    VARCHAR(64)  NOT NULL,
    parent_code VARCHAR(64)  NOT NULL DEFAULT '',
    menu_code   VARCHAR(64)  NOT NULL,
    menu_name   VARCHAR(128) NOT NULL,
    sort_order  INT          NOT NULL DEFAULT 0,
    is_public   TINYINT(1)   NOT NULL DEFAULT 0,
    meta        TEXT         NULL,
    status      VARCHAR(32)  NOT NULL DEFAULT 'enabled',
    created_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at  DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_menu UNIQUE (app_code, menu_code),
    KEY ix_menu_parent (app_code, parent_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='菜单结构表';

CREATE TABLE IF NOT EXISTS auth_menu_permission (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    app_code        VARCHAR(64) NOT NULL,
    menu_code       VARCHAR(64) NOT NULL,
    permission_code VARCHAR(64) NOT NULL,
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    CONSTRAINT uk_menu_permission UNIQUE (app_code, menu_code, permission_code),
    KEY ix_menu_perm_permission (app_code, permission_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin COMMENT='菜单与功能权限关联表';
