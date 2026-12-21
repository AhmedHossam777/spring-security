create table tasks
(
    id          bigint generated always as identity (start with 41) primary key,
    title       varchar(120) not null,
    assignee_id bigint references accounts (id),
    completed   boolean      not null default false,
    check (not completed or assignee_id is not null)
);

create index tasks_assignee_id_id_idx on tasks (assignee_id, id);