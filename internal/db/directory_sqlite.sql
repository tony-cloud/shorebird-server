CREATE TABLE IF NOT EXISTS enterprises (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enterprise_domains (
    domain TEXT PRIMARY KEY,
    enterprise_id INTEGER NOT NULL REFERENCES enterprises(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS enterprise_organizations (
    organization_id INTEGER PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enterprise_id INTEGER NOT NULL REFERENCES enterprises(id) ON DELETE CASCADE,
    default_role TEXT CHECK(default_role IN ('viewer', 'developer'))
);
CREATE INDEX IF NOT EXISTS directory_organizations ON enterprise_organizations(enterprise_id);
CREATE TABLE IF NOT EXISTS enterprise_memberships (
    enterprise_id INTEGER NOT NULL REFERENCES enterprises(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member', 'billingManager')),
    removed_at TEXT,
    removed_by_email TEXT,
    PRIMARY KEY (enterprise_id, user_id)
);
CREATE INDEX IF NOT EXISTS directory_people ON enterprise_memberships(user_id);
CREATE TABLE IF NOT EXISTS service_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('viewer','developer','appManager','auditor')),
    created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_auth_at TEXT
);
CREATE INDEX IF NOT EXISTS service_accounts_org ON service_accounts(organization_id);
CREATE TABLE IF NOT EXISTS service_account_trust_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id BIGINT NOT NULL REFERENCES service_accounts(id) ON DELETE CASCADE,
    created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TEXT,
    repository_owner TEXT NOT NULL,
    repository_owner_id BIGINT NOT NULL CHECK(repository_owner_id > 0),
    repository_name TEXT NOT NULL,
    workflow_path TEXT NOT NULL,
    environment TEXT,
    ref_pattern TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS trust_rule_scope ON service_account_trust_rules(
    account_id, lower(repository_owner), lower(repository_name),
    workflow_path, lower(coalesce(environment,'')), coalesce(ref_pattern,'')
);
CREATE TABLE IF NOT EXISTS directory_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    enterprise_id INTEGER REFERENCES enterprises(id) ON DELETE CASCADE,
    organization_id INTEGER,
    actor_id INTEGER,
    operation TEXT NOT NULL,
    activity INTEGER NOT NULL,
    resource TEXT NOT NULL,
    target_id BIGINT NOT NULL,
    role TEXT,
    occurred_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS directory_events ON directory_audit(enterprise_id, id);
INSERT INTO sqlite_sequence(name,seq)
    SELECT 'service_accounts',2147483647 WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='service_accounts');
CREATE TRIGGER IF NOT EXISTS directory_membership_add AFTER INSERT ON organization_memberships
BEGIN
    INSERT INTO directory_audit (enterprise_id,organization_id,operation,activity,resource,target_id,role,occurred_ms)
        SELECT enterprise_id, organization_id, 'organization.member.add', 1, 'user',
            NEW.user_id, NEW.role, CAST(unixepoch('subsec') * 1000 AS INTEGER)
        FROM enterprise_organizations WHERE organization_id = NEW.organization_id;
END;
CREATE TRIGGER IF NOT EXISTS directory_membership_update AFTER UPDATE OF role ON organization_memberships
BEGIN
    INSERT INTO directory_audit (enterprise_id,organization_id,operation,activity,resource,target_id,role,occurred_ms)
        SELECT enterprise_id, organization_id, 'organization.member.update', 3, 'user',
            NEW.user_id, NEW.role, CAST(unixepoch('subsec') * 1000 AS INTEGER)
        FROM enterprise_organizations WHERE organization_id = NEW.organization_id;
END;
CREATE TRIGGER IF NOT EXISTS directory_membership_remove AFTER DELETE ON organization_memberships
BEGIN
    INSERT INTO directory_audit (enterprise_id,organization_id,operation,activity,resource,target_id,role,occurred_ms)
        SELECT enterprise_id, organization_id, 'organization.member.remove', 4, 'user',
            OLD.user_id, OLD.role, CAST(unixepoch('subsec') * 1000 AS INTEGER)
        FROM enterprise_organizations WHERE organization_id = OLD.organization_id;
END;
