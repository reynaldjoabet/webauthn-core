-- PostgreSQL 19. Run by the deployment as the user that owns the tables, never by the server.
--
-- Three database users: the owner (runs this file), the application (owns nothing, is neither
-- superuser nor BYPASSRLS, and gets only
--   grant select, insert, update, delete on webauthn_credentials, webauthn_ceremonies to <app>;
-- never TRUNCATE), and one for the cross-tenant cleanup job (BYPASSRLS, delete on
-- webauthn_ceremonies only).

set lock_timeout = '5s';

-- The tenant of this transaction, or an error if none is set. The application sets it with
-- select set_config('app.current_tenant_id', $1, true), a bound parameter, in the same
-- transaction as its queries. A missing tenant is a bug: TN001 is answered with 500, never
-- with "not found" or an empty list.
create function current_tenant() returns uuid
  language plpgsql stable parallel safe
as $$
declare
  tenant text := nullif(current_setting('app.current_tenant_id', true), '');
begin
  if tenant is null then
    raise exception 'no tenant is set in this transaction' using errcode = 'TN001';
  end if;
  return tenant::uuid;
end
$$;

-- ---------------------------------------------------------------------------
-- Credentials
-- ---------------------------------------------------------------------------

create table webauthn_credentials (
  id uuid primary key default uuidv7(),
  tenant_id uuid not null,
  user_account_id uuid not null,

  user_handle bytea not null,
  rp_id text not null,

  credential_type text not null,
  credential_id bytea not null,

  public_key_cose bytea not null,
  cose_algorithm integer not null,

  sign_count bigint not null,
  uv_initialized boolean not null,

  transports text[] not null default array[]::text[],

  backup_eligible boolean not null,
  backup_state boolean not null,

  aaguid bytea null,
  attestation_format text not null,
  attestation_object bytea null,
  attestation_client_data_json bytea null,

  nickname text null,
  created_at timestamptz not null default now(),
  last_used_at timestamptz null,
  disabled_at timestamptz null,

  -- The tenant is part of the key, so "already registered" never tells one tenant about another's.
  constraint uq_webauthn_credentials_credential unique (tenant_id, rp_id, credential_id),
  constraint ck_webauthn_credentials_type check (credential_type = 'public-key'),
  -- SignCount: a 32-bit unsigned counter.
  constraint ck_webauthn_credentials_sign_count check (sign_count between 0 and 4294967295),
  constraint ck_webauthn_credentials_user_handle_len check (octet_length(user_handle) between 1 and 64),
  constraint ck_webauthn_credentials_credential_id_len check (octet_length(credential_id) between 1 and 1023),
  constraint ck_webauthn_credentials_public_key_len check (octet_length(public_key_cose) >= 1),
  constraint ck_webauthn_credentials_aaguid_len check (aaguid is null or octet_length(aaguid) = 16),
  constraint ck_webauthn_credentials_attestation_format check (attestation_format <> ''),
  constraint ck_webauthn_credentials_backup_flags check (backup_eligible = true or backup_state = false)
);

-- A user's active credentials (excludeCredentials / allowCredentials).
create index idx_webauthn_credentials_user
  on webauthn_credentials (tenant_id, user_account_id)
  where disabled_at is null;

alter table webauthn_credentials enable row level security;
alter table webauthn_credentials force row level security;
create policy webauthn_credentials_tenant on webauthn_credentials
  using (tenant_id = current_tenant());

-- After a verified assertion, update the counter in one statement that also holds the rule.
-- Exactly one row must change; zero means the credential is gone or disabled, or its counter
-- did not go up (a possibly cloned authenticator). Both counters at 0 means it keeps none.
--
-- update webauthn_credentials
--    set sign_count = $3, backup_state = $4, last_used_at = now()
--  where rp_id = $1
--    and credential_id = $2
--    and disabled_at is null
--    and ($3 > sign_count or ($3 = 0 and sign_count = 0));

-- ---------------------------------------------------------------------------
-- Ceremonies: one-time challenges
-- ---------------------------------------------------------------------------

create table webauthn_ceremonies (
  -- Not uuidv7(): the id is sent to the browser, and a v7 id shows when it was made.
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  ceremony_type text not null,

  rp_id text not null,
  origin text not null,

  user_account_id uuid null,
  user_handle bytea null,

  challenge bytea not null,

  requested_user_verification text not null,
  attestation text null,

  allow_credential_ids bytea[] not null default array[]::bytea[],
  exclude_credential_ids bytea[] not null default array[]::bytea[],

  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz null,

  constraint ck_webauthn_ceremonies_type check (ceremony_type in ('registration', 'authentication')),
  -- RegistrationCeremony always has the user.
  constraint ck_webauthn_ceremonies_registration_user check (
    ceremony_type <> 'registration' or (user_account_id is not null and user_handle is not null)
  ),
  -- ChallengeBytes: at least 16 bytes.
  constraint ck_webauthn_ceremonies_challenge_len check (octet_length(challenge) >= 16),
  constraint ck_webauthn_ceremonies_user_handle_len check (user_handle is null or octet_length(user_handle) between 1 and 64),
  constraint ck_webauthn_ceremonies_user_verification check (
    requested_user_verification in ('required', 'preferred', 'discouraged')
  ),
  constraint ck_webauthn_ceremonies_attestation check (
    attestation is null or attestation in ('none', 'indirect', 'direct', 'enterprise')
  ),
  constraint ck_webauthn_ceremonies_expiry check (expires_at > created_at)
);

-- For the cleanup job, which deletes used and unused ceremonies alike once they have expired.
create index idx_webauthn_ceremonies_expiry
  on webauthn_ceremonies (expires_at);

alter table webauthn_ceremonies enable row level security;
alter table webauthn_ceremonies force row level security;
create policy webauthn_ceremonies_tenant on webauthn_ceremonies
  using (tenant_id = current_tenant());

-- Use a ceremony up in one statement, never with a read followed by a write. One row: it was
-- ours, unused and not expired. Zero: unknown, of the other kind, already used or expired, and
-- the request is refused.
--
-- update webauthn_ceremonies
--    set consumed_at = now()
--  where id = $1
--    and ceremony_type = $2
--    and consumed_at is null
--    and expires_at > now()
-- returning rp_id, origin, user_account_id, user_handle, challenge,
--           requested_user_verification, attestation,
--           allow_credential_ids, exclude_credential_ids;

-- Cleanup, cross-tenant, in batches with one transaction each:
--
-- delete from webauthn_ceremonies
--  where id in (select id from webauthn_ceremonies
--                where expires_at < now() - interval '1 hour'
--                order by expires_at
--                limit 1000);
