-- Milestone 0 MySQL 5.5.62 initialization script
-- Uses InnoDB, utf8mb4, and mysql_native_password (native default in MySQL 5.5).

ALTER DATABASE `bifrost_src`
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

GRANT ALL PRIVILEGES ON `bifrost_src`.* TO 'bifrost_sync'@'%';
GRANT PROCESS ON *.* TO 'bifrost_sync'@'%';
FLUSH PRIVILEGES;

USE `bifrost_src`;

-- SPEC.md Section 7.1: Outbox system table (no JSON type, InnoDB)
CREATE TABLE IF NOT EXISTS `sync_outbox` (
    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `table_name` VARCHAR(128) NOT NULL,
    `op_type` CHAR(1) NOT NULL,
    `old_pk_payload` MEDIUMBLOB NULL,
    `new_pk_payload` MEDIUMBLOB NULL,
    `status` TINYINT UNSIGNED NOT NULL DEFAULT 0,
    `attempts` INT UNSIGNED NOT NULL DEFAULT 0,
    `created_at` DATETIME NOT NULL,
    `next_attempt_at` DATETIME NOT NULL,
    `acked_at` DATETIME NULL,
    `last_error` TEXT NULL,
    PRIMARY KEY (`id`),
    KEY `idx_pending` (`status`, `next_attempt_at`, `id`),
    KEY `idx_acked` (`status`, `acked_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Single-PK business table for PoC tests A, B, C, F, G, H
CREATE TABLE IF NOT EXISTS `poc_items` (
    `id` BIGINT UNSIGNED NOT NULL,
    `name` VARCHAR(128) NOT NULL,
    `amount` DECIMAL(18, 4) NOT NULL DEFAULT 0.0000,
    `updated_at` DATETIME NOT NULL,
    PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Composite-PK business table for PoC test F (and PkPayload binary encoding validation)
CREATE TABLE IF NOT EXISTS `poc_composite_items` (
    `tenant_id` INT UNSIGNED NOT NULL,
    `item_code` VARCHAR(64) NOT NULL,
    `label` VARCHAR(128) NOT NULL,
    `payload` VARBINARY(255) NULL,
    PRIMARY KEY (`tenant_id`, `item_code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Parent and child tables for PoC test E (foreign key cascades, TRUNCATE, LOAD DATA)
CREATE TABLE IF NOT EXISTS `poc_parents` (
    `id` INT UNSIGNED NOT NULL,
    `code` VARCHAR(64) NOT NULL,
    `title` VARCHAR(128) NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_poc_parents_code` (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `poc_children_cascade` (
    `id` INT UNSIGNED NOT NULL,
    `parent_id` INT UNSIGNED NOT NULL,
    `note` VARCHAR(128) NOT NULL,
    PRIMARY KEY (`id`),
    KEY `idx_children_cascade_parent` (`parent_id`),
    CONSTRAINT `fk_children_cascade_parent`
        FOREIGN KEY (`parent_id`) REFERENCES `poc_parents` (`id`)
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `poc_children_set_null` (
    `id` INT UNSIGNED NOT NULL,
    `parent_id` INT UNSIGNED NULL,
    `note` VARCHAR(128) NOT NULL,
    PRIMARY KEY (`id`),
    KEY `idx_children_set_null_parent` (`parent_id`),
    CONSTRAINT `fk_children_set_null_parent`
        FOREIGN KEY (`parent_id`) REFERENCES `poc_parents` (`id`)
        ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Dedicated table for PoC test D (Trigger conflict detection)
CREATE TABLE IF NOT EXISTS `poc_trigger_conflict` (
    `id` INT UNSIGNED NOT NULL,
    `val` VARCHAR(64) NOT NULL,
    PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
