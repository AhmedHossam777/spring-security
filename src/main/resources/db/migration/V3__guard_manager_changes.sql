create table role_change_guard
(
    id integer primary key check (id = 1)
);

insert into role_change_guard (id)
values (1);