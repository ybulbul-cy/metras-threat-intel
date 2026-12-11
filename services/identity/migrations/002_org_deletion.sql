-- Organization deletion (FR-31): the runtime role may remove an organization's identity rows after every
-- service has purged its data. Audit rows are kept (they hold identifiers only).
GRANT DELETE ON organizations, api_keys, invitations TO :app_role;
