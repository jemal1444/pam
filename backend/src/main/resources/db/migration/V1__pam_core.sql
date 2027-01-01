CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE pam_asset (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name varchar(160) NOT NULL,
  hostname varchar(253) NOT NULL,
  protocol varchar(24) NOT NULL CHECK (protocol IN ('SSH','RDP','HTTPS','POSTGRES','MYSQL','KUBERNETES')),
  environment varchar(32) NOT NULL,
  criticality varchar(24) NOT NULL,
  owner_team varchar(120),
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(hostname, protocol)
);

CREATE TABLE pam_access_request (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  asset_id uuid NOT NULL REFERENCES pam_asset(id),
  requester_subject varchar(200) NOT NULL,
  justification text NOT NULL,
  ticket_reference varchar(120) NOT NULL,
  access_level varchar(40) NOT NULL,
  requested_minutes integer NOT NULL CHECK (requested_minutes BETWEEN 5 AND 240),
  status varchar(20) NOT NULL CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED','REVOKED')),
  approver_subject varchar(200),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  CHECK (approver_subject IS NULL OR approver_subject <> requester_subject)
);

CREATE TABLE pam_session (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id uuid NOT NULL REFERENCES pam_access_request(id),
  user_subject varchar(200) NOT NULL,
  asset_id uuid NOT NULL REFERENCES pam_asset(id),
  gateway_session_ref varchar(300),
  recording_object_ref varchar(500),
  recording_sha256 char(64),
  started_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz,
  status varchar(20) NOT NULL
);

CREATE TABLE pam_audit_event (
  id bigserial PRIMARY KEY,
  event_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  actor_subject varchar(200) NOT NULL,
  event_type varchar(100) NOT NULL,
  resource_type varchar(80) NOT NULL,
  resource_id varchar(200),
  event_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  previous_hash char(64),
  event_hash char(64) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_pam_audit_created ON pam_audit_event(created_at);
CREATE INDEX idx_pam_request_status ON pam_access_request(status);
CREATE INDEX idx_pam_session_user ON pam_session(user_subject, started_at DESC);

CREATE TABLE pam_secret_reference (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  asset_id uuid NOT NULL REFERENCES pam_asset(id),
  vault_path varchar(500) NOT NULL,
  secret_key varchar(120) NOT NULL,
  credential_type varchar(40) NOT NULL,
  rotation_policy varchar(120),
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(asset_id, vault_path, secret_key)
);

CREATE TABLE pam_risk_alert (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subject varchar(200) NOT NULL,
  asset_id uuid REFERENCES pam_asset(id),
  risk_score numeric(5,2) NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  severity varchar(20) NOT NULL,
  reason text NOT NULL,
  disposition varchar(30) NOT NULL DEFAULT 'OPEN',
  created_at timestamptz NOT NULL DEFAULT now()
);
