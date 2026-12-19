create table accounts
(
    id            bigint generated always as identity primary key,
    username      varchar(50)  not null unique,
    password_hash varchar(255) not null
);

create table account_roles
(
    account_id bigint      not null references accounts (id) on delete cascade,
    role_name  varchar(20) not null check (role_name in ('MEMBER', 'MANAGER')),
    primary key (account_id, role_name)
);