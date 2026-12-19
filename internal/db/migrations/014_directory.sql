-- +goose Up
CREATE TABLE enterprises (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL
);
CREATE TABLE enterprise_domains (
    domain TEXT PRIMARY KEY,
    enterprise_id INTEGER NOT NULL REFERENCES enterprises(id) ON DELETE CASCADE
);
CREATE TABLE enterprise_organizations (
    organization_id INTEGER PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    enterprise_id INTEGER NOT NULL REFERENCES enterprises(id) ON DELETE CASCADE,
    default_role TEXT CHECK(default_role IN ('viewer', 'developer'))
);
CREATE INDEX directory_organizations ON enterprise_organizations(enterprise_id);
CREATE TABLE enterprise_memberships (
    enterprise_id INTEGER NOT NULL REFERENCES enterprises(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member', 'billingManager')),
    removed_at TIMESTAMPTZ,
    removed_by_email TEXT,
    PRIMARY KEY (enterprise_id, user_id)
);
CREATE INDEX directory_people ON enterprise_memberships(user_id);
CREATE TABLE service_accounts (
    id BIGINT GENERATED ALWAYS AS IDENTITY (START WITH 2147483648) PRIMARY KEY,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('viewer','developer','appManager','auditor')),
    created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_auth_at TIMESTAMPTZ
);
CREATE INDEX service_accounts_org ON service_accounts(organization_id);
CREATE TABLE service_account_trust_rules (
    id SERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES service_accounts(id) ON DELETE CASCADE,
    created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMPTZ,
    repository_owner TEXT NOT NULL,
    repository_owner_id BIGINT NOT NULL CHECK(repository_owner_id > 0),
    repository_name TEXT NOT NULL,
    workflow_path TEXT NOT NULL,
    environment TEXT,
    ref_pattern TEXT
);
CREATE UNIQUE INDEX trust_rule_scope ON service_account_trust_rules(
    account_id, lower(repository_owner), lower(repository_name),
    workflow_path, lower(coalesce(environment,'')), coalesce(ref_pattern,'')
);
CREATE TABLE directory_audit (
    id SERIAL PRIMARY KEY,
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
CREATE INDEX directory_events ON directory_audit(enterprise_id, id);

-- +goose StatementBegin
CREATE FUNCTION audit_organization_membership() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    member organization_memberships%ROWTYPE;
    action TEXT;
    activity_id INTEGER;
BEGIN
    IF TG_OP = 'DELETE' THEN
        member := OLD;
        action := 'remove';
        activity_id := 4;
    ELSIF TG_OP = 'UPDATE' THEN
        member := NEW;
        action := 'update';
        activity_id := 3;
    ELSE
        member := NEW;
        action := 'add';
        activity_id := 1;
    END IF;
    INSERT INTO directory_audit (enterprise_id,organization_id,operation,activity,resource,target_id,role,occurred_ms)
        SELECT enterprise_id, organization_id, 'organization.member.' || action, activity_id, 'user',
            member.user_id, member.role, floor(extract(epoch FROM clock_timestamp()) * 1000)
        FROM enterprise_organizations WHERE organization_id = member.organization_id;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER directory_membership AFTER INSERT OR UPDATE OF role OR DELETE ON organization_memberships
    FOR EACH ROW EXECUTE FUNCTION audit_organization_membership();

-- +goose Down
DROP TRIGGER directory_membership ON organization_memberships;
DROP FUNCTION audit_organization_membership();
DROP TABLE directory_audit, service_account_trust_rules, service_accounts,
    enterprise_memberships, enterprise_organizations, enterprise_domains, enterprises;
