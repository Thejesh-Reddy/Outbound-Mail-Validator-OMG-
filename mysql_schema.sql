/*

Table 1 – users

S.No	Field name	Data type	Key
1	user_id	INT UNSIGNED	PK
2	account_id	INT NOT NULL
3   full_name	VARCHAR(100)	
3	email	VARCHAR(320)	UK
4	password_hash	VARCHAR(255)	
5	status	ENUM	
6	created_at	DATETIME	
7	updated_at	DATETIME	



Table 2 – sessions
S.No	Field name	Data type	Key
1	session_id	BIGINT UNSIGNED	PK
2	user_id	INT UNSIGNED	FK
3	account_id	INT NOT NULL	
4	token	CHAR(64)	UK
5	expires_at	DATETIME	
6	created_at	DATETIME	
7	updated_at	DATETIME	




Table 3 – content_security_audits
S.No	Field name	Data type	Key
1	audit_id	BIGINT UNSIGNED	PK UK
-	reference_id	VARCHAR(128) NULL	Optional
2	account_id	INT NOT NULL	
3	sender_address	VARCHAR(320)	
4	subject	TEXT	
5	body_content	LONGTEXT	
6	status	ENUM	
7	is_valid_format	TINYINT(1)	
8	confidence_score	DECIMAL(5,2)	
9	ml_validated_response	TEXT	
10	exception_details	JSON	
11	audit_checklist_log	JSON	
12	total_audit_result	JSON	
13	security_flags	JSON	
14	is_audit_passed	TINYINT(1)	
15	verdict	ENUM	
16	processing_time_ms	DECIMAL(12,3)	
17	created_at	DATETIME	
18	updated_at	DATETIME




Table 4 – content_security_audit_text
S.No	Field name	Data type	Key
1	text_audit_id	BIGINT UNSIGNED	PK
2	audit_id	BIGINT UNSIGNED	FK, UK
-	reference_id	VARCHAR(128) NULL	Optional
3	account_id	INT NOT NULL	FK
4	text	JSON	
5	text_status	ENUM	
6	text_confidence_score	DECIMAL(5,2)	
7	validated_text_response	TEXT
9	created_at	DATETIME	



Table 5 – content_security_audit_urls
S.No	Field name	Data type	Key
1	url_audit_id	BIGINT UNSIGNED	PK
2	audit_id	BIGINT UNSIGNED	FK, UK
-	reference_id	VARCHAR(128) NULL	Optional
3	account_id	INT NOT NULL	FK
4	url	JSON	
5	url_status	ENUM	
6	url_confidence_score	DECIMAL(5,2)	
7	validated_url_response	TEXT
8	created_at	DATETIME	


Table 6 – content_security_audit_attachments
S.No	Field name	Data type	Key
1	attachment_audit_id	BIGINT UNSIGNED	PK
2	audit_id	BIGINT UNSIGNED	FK, UK
-	reference_id	VARCHAR(128) NULL	Optional
3	account_id	INT NOT NULL	FK
4	attachment	JSON	
5	attachments_status	ENUM	
6	attachments_confidence_score	DECIMAL(5,2)	
7	validated_attachment_response	TEXT	
8	attachments_type	VARCHAR(30)
9	created_at	DATETIME


Table 7 - content_security_audit_checklist
S.No	Field name	Data type	Key
1	checklist_id	BIGINT UNSIGNED	PK
2	audit_id	BIGINT UNSIGNED	FK
-	reference_id	VARCHAR(128) NULL	Optional
3	account_id	INT NOT NULL	FK
4	check_list	JSON

*/
-- ------------------------------------------
-- Database
-- ------------------------------------------
CREATE DATABASE IF NOT EXISTS omg_n_database CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE omg_n_database;

-- ------------------------------------------
-- TABLE 1: users
-- ------------------------------------------

CREATE TABLE IF NOT EXISTS users (
    user_id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    account_id INT NOT NULL DEFAULT 0,
    created_by INT UNSIGNED NULL DEFAULT NULL,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(320) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    status ENUM('active','inactive','suspended','deleted') NOT NULL DEFAULT 'active',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_status (status),
    KEY idx_users_created_by (created_by)
) ENGINE=InnoDB
  AUTO_INCREMENT=1000
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

/*
LEGACY DATABASE UPGRADE - MANUAL ONLY

The CREATE TABLE definition above is the complete schema for new databases.
The application intentionally does not alter existing production tables at
startup. For an older database, inspect users first and run only the changes
that are missing:

ALTER TABLE users
    ADD COLUMN created_by INT UNSIGNED NULL DEFAULT NULL,
    ADD INDEX idx_users_created_by (created_by);

UPDATE users
SET updated_at = created_at
WHERE updated_at IS NULL;

ALTER TABLE users
    MODIFY updated_at DATETIME NOT NULL
        DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP;

Do not rerun an ALTER statement if its column/index/definition is already
present. Existing created_by values cannot be inferred safely and stay NULL.
*/

-- ------------------------------------------
-- TABLE 2: sessions
-- ------------------------------------------

CREATE TABLE IF NOT EXISTS sessions (
    session_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id INT UNSIGNED NOT NULL,
    account_id INT NOT NULL,
    token CHAR(64) NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (session_id),
    UNIQUE KEY uq_sessions_token (token),
    KEY idx_sessions_user_id (user_id),
    KEY idx_sessions_account_id (account_id),
    KEY idx_sessions_expires_at (expires_at),
    CONSTRAINT fk_sessions_user_id
        FOREIGN KEY (user_id)
        REFERENCES users (user_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB
  AUTO_INCREMENT=1000
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;


-- ------------------------------------------
-- TABLE 3: content_security_audits
-- ------------------------------------------

CREATE TABLE IF NOT EXISTS content_security_audits (
    audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    reference_id VARCHAR(128) NULL DEFAULT NULL,
    account_id INT NOT NULL,
    sender_address VARCHAR(320) NULL DEFAULT NULL,
    subject TEXT NOT NULL,
    body_content LONGTEXT NULL,
    status ENUM('safe','warning','restricted','none') NOT NULL DEFAULT 'none',
    is_valid_format TINYINT(1) NOT NULL DEFAULT 0,
    confidence_score DECIMAL(5,2) NOT NULL,
    ml_validated_response TEXT NULL,
    exception_details JSON NULL,
    audit_checklist_log JSON NULL,
    total_audit_result JSON NULL,
    security_flags JSON NULL,
    is_audit_passed TINYINT(1) NOT NULL DEFAULT 0,
    verdict ENUM('PENDING','PASS','QUARANTINE','BLOCK','MANUAL_REVIEW') NOT NULL DEFAULT 'PENDING',
    processing_time_ms DECIMAL(12,3) NULL DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NULL DEFAULT NULL ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (audit_id),
    UNIQUE KEY uq_audits_audit_account (audit_id, account_id),
    KEY idx_audits_account_created (account_id,created_at),
    KEY idx_audits_account_reference (account_id,reference_id),
    KEY idx_audits_sender_address (sender_address),
    KEY idx_audits_verdict_status (verdict, status),
    CONSTRAINT chk_audits_confidence_score
        CHECK (confidence_score BETWEEN 0.00 AND 100.00),
    CONSTRAINT chk_audits_valid_format
        CHECK (is_valid_format IN (0, 1)),
    CONSTRAINT chk_audits_passed
        CHECK (is_audit_passed IN (0, 1)),
    CONSTRAINT chk_audits_processing_time
        CHECK (processing_time_ms >= 0)
) ENGINE=InnoDB
  AUTO_INCREMENT=1000
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;



-- ------------------------------------------
-- TABLE 4: content_security_audit_text
-- ------------------------------------------

CREATE TABLE IF NOT EXISTS content_security_audit_text (
    text_audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    audit_id BIGINT UNSIGNED NOT NULL,
    reference_id VARCHAR(128) NULL DEFAULT NULL,
    account_id INT NOT NULL,
    text JSON NULL,
    text_status ENUM('safe','warning','restricted','empty') NOT NULL DEFAULT 'empty',
    text_confidence_score DECIMAL(5,2) NULL,
    validated_text_response TEXT NULL,
    text_type VARCHAR(30) NULL DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (text_audit_id),
    UNIQUE KEY uq_audit_text_transaction (audit_id),
    KEY idx_audit_text_transaction_account (audit_id,account_id),
    KEY idx_audit_text_account_created (account_id,created_at),
    KEY idx_audit_text_status (text_status),
    KEY idx_audit_text_type (text_type),
    CONSTRAINT fk_audit_text_transaction
        FOREIGN KEY (audit_id, account_id)
        REFERENCES content_security_audits (audit_id,account_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE,
    CONSTRAINT chk_audit_text_confidence
        CHECK (text_confidence_score BETWEEN 0.00 AND 100.00)
) ENGINE=InnoDB
  AUTO_INCREMENT=1000
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------
-- TABLE 5: content_security_audit_urls
-- ------------------------------------------

CREATE TABLE IF NOT EXISTS content_security_audit_urls (
    url_audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    audit_id BIGINT UNSIGNED NOT NULL,
    reference_id VARCHAR(128) NULL DEFAULT NULL,
    account_id INT NOT NULL,
    url JSON NULL,
    url_status ENUM('safe','warning','restricted','empty') NOT NULL DEFAULT 'empty',
    url_confidence_score DECIMAL(5,2) NULL,
    validated_url_response TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (url_audit_id),
    UNIQUE KEY uq_audit_urls_transaction (audit_id),
    KEY idx_audit_urls_transaction_account (audit_id,account_id),
    KEY idx_audit_urls_account_created (account_id,created_at),
    KEY idx_audit_urls_status (url_status),
    CONSTRAINT fk_audit_urls_transaction
        FOREIGN KEY (audit_id, account_id)
        REFERENCES content_security_audits (audit_id,account_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE,
    CONSTRAINT chk_audit_urls_confidence
        CHECK (url_confidence_score BETWEEN 0.00 AND 100.00)
) ENGINE=InnoDB
  AUTO_INCREMENT=1000
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;


-- ------------------------------------------
-- TABLE 6: content_security_audit_attachments
-- ------------------------------------------

CREATE TABLE IF NOT EXISTS content_security_audit_attachments (
    attachment_audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    audit_id BIGINT UNSIGNED NOT NULL,
    reference_id VARCHAR(128) NULL DEFAULT NULL,
    account_id INT NOT NULL,
    attachment JSON NULL,
    attachments_status ENUM('safe','warning','restricted','empty') NOT NULL DEFAULT 'empty',
    attachments_confidence_score DECIMAL(5,2) NULL,
    validated_attachment_response TEXT NULL,
    attachments_type VARCHAR(30) NULL DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (attachment_audit_id),
    UNIQUE KEY uq_audit_attachments_transaction (audit_id),
    KEY idx_audit_attachments_transaction_account (audit_id,account_id),
    KEY idx_audit_attachments_account_created (account_id,created_at),
    KEY idx_audit_attachments_status (attachments_status),
    KEY idx_audit_attachments_type (attachments_type),
    CONSTRAINT fk_audit_attachments_transaction
        FOREIGN KEY (audit_id, account_id)
        REFERENCES content_security_audits (audit_id,account_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE,
    CONSTRAINT chk_audit_attachments_confidence
        CHECK (attachments_confidence_score BETWEEN 0.00 AND 100.00)
) ENGINE=InnoDB
  AUTO_INCREMENT=1000
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;


-- ------------------------------------------
-- TABLE 7: content_security_audit_checklist
-- ------------------------------------------

CREATE TABLE IF NOT EXISTS content_security_audit_checklist (
    checklist_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    audit_id BIGINT UNSIGNED NOT NULL,
    reference_id VARCHAR(128) NULL DEFAULT NULL,
    account_id INT NOT NULL,
    check_list JSON NOT NULL,
    PRIMARY KEY (checklist_id),
    UNIQUE KEY uq_checklist_audit_id (audit_id),
    KEY idx_checklist_audit_account (audit_id, account_id),
    KEY idx_checklist_account_id (account_id),
    CONSTRAINT fk_checklist_audit
        FOREIGN KEY (audit_id, account_id)
        REFERENCES content_security_audits (audit_id, account_id)
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB
  AUTO_INCREMENT=1000
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;


-- Existing database upgrade: run with application stopped and backup available.
-- MySQL DDL commits implicitly; existing reference IDs are not overwritten.

SET @ddl = IF(EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'content_security_audits' AND COLUMN_NAME = 'reference_id'), 'SELECT ''content_security_audits: reference_id already exists'' AS migration_status', 'ALTER TABLE `content_security_audits` ADD COLUMN reference_id VARCHAR(128) NULL DEFAULT NULL AFTER audit_id');
PREPARE omg_stmt FROM @ddl;
EXECUTE omg_stmt;
DEALLOCATE PREPARE omg_stmt;

SET @ddl = IF(EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'content_security_audit_text' AND COLUMN_NAME = 'reference_id'), 'SELECT ''content_security_audit_text: reference_id already exists'' AS migration_status', 'ALTER TABLE `content_security_audit_text` ADD COLUMN reference_id VARCHAR(128) NULL DEFAULT NULL AFTER audit_id');
PREPARE omg_stmt FROM @ddl;
EXECUTE omg_stmt;
DEALLOCATE PREPARE omg_stmt;

SET @ddl = IF(EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'content_security_audit_urls' AND COLUMN_NAME = 'reference_id'), 'SELECT ''content_security_audit_urls: reference_id already exists'' AS migration_status', 'ALTER TABLE `content_security_audit_urls` ADD COLUMN reference_id VARCHAR(128) NULL DEFAULT NULL AFTER audit_id');
PREPARE omg_stmt FROM @ddl;
EXECUTE omg_stmt;
DEALLOCATE PREPARE omg_stmt;

SET @ddl = IF(EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'content_security_audit_attachments' AND COLUMN_NAME = 'reference_id'), 'SELECT ''content_security_audit_attachments: reference_id already exists'' AS migration_status', 'ALTER TABLE `content_security_audit_attachments` ADD COLUMN reference_id VARCHAR(128) NULL DEFAULT NULL AFTER audit_id');
PREPARE omg_stmt FROM @ddl;
EXECUTE omg_stmt;
DEALLOCATE PREPARE omg_stmt;

SET @ddl = IF(EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'content_security_audit_checklist' AND COLUMN_NAME = 'reference_id'), 'SELECT ''content_security_audit_checklist: reference_id already exists'' AS migration_status', 'ALTER TABLE `content_security_audit_checklist` ADD COLUMN reference_id VARCHAR(128) NULL DEFAULT NULL AFTER audit_id');
PREPARE omg_stmt FROM @ddl;
EXECUTE omg_stmt;
DEALLOCATE PREPARE omg_stmt;

SET @ddl = IF(EXISTS(SELECT 1 FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'content_security_audits' AND INDEX_NAME = 'idx_audits_account_reference'), 'SELECT ''Reference index already exists'' AS migration_status', 'ALTER TABLE content_security_audits ADD INDEX idx_audits_account_reference (account_id, reference_id)');
PREPARE omg_stmt FROM @ddl;
EXECUTE omg_stmt;
DEALLOCATE PREPARE omg_stmt;

-- Verify all five columns are VARCHAR(128), nullable, default NULL.
SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_DEFAULT
FROM INFORMATION_SCHEMA.COLUMNS
WHERE TABLE_SCHEMA = DATABASE() AND COLUMN_NAME = 'reference_id'
ORDER BY TABLE_NAME;
