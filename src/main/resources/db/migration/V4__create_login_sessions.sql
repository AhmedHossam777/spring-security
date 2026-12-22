create table login_sessions
(
    id         uuid primary key,
    account_id bigint      not null references accounts (id) on delete cascade,
    expires_at timestamptz not null
);

create index login_sessions_account_idx on login_sessions (account_id);

create table refresh_tokens
(
    id         bigint generated always as identity primary key,
    session_id uuid        not null references login_sessions (id) on delete cascade,
    token_hash varchar(64) not null unique,
    used_at    timestamptz
);

create index refresh_tokens_session_idx on refresh_tokens (session_id);