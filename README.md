# Task Manager API with Spring Security

A Spring Boot REST API for learning how authentication, roles, and task ownership work together. Managers create and assign tasks. Members can read and complete only the tasks assigned to them.

The API uses Java 17, Spring Boot 4.2.1, Spring Security, Spring Data JPA, and PostgreSQL 18. Flyway manages the database schema.

## Try it without Docker

With JDK 17, Bash, OpenSSL, curl with `--json` support, and jq installed, run this from the repository root.

```bash
./check-tasks.sh
```

The script starts a temporary server with an in-memory H2 database and its own signing keys. It checks public, authenticated, and role-restricted requests, then shuts down. A successful run prints `200 401 401 200 403 200 401 200 403`, one status per line.

## Run locally with PostgreSQL

You'll also need Docker with Docker Compose. The repository includes the Maven Wrapper.

### 1. Create local credentials

Run these commands once from the repository root. Docker Compose and Spring Boot both read `TASK_DB_PASSWORD` from `.env`. Git ignores `.env` and `.keys/`.

```bash
(
  umask 077
  test -e .env || printf 'TASK_DB_PASSWORD=%s\n' "$(openssl rand -hex 24)" > .env
  mkdir -p .keys
  if [ ! -e .keys/access-private.pem ] && [ ! -e .keys/access-public.pem ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out .keys/access-private.pem
    openssl pkey -in .keys/access-private.pem -pubout -out .keys/access-public.pem
  fi
)
```

### 2. Start the database and API

```bash
docker compose up -d --wait
./mvnw spring-boot:run -Dspring-boot.run.profiles=demo
```

PostgreSQL listens on `127.0.0.1:15489`. The API runs at `http://127.0.0.1:18089`. Open [`/hello`](http://127.0.0.1:18089/hello) to check that it returns `Task Manager is running`.

The `demo` profile creates these local accounts **only when the accounts table is empty**.

| Username | Password | Role |
| --- | --- | --- |
| `adam` | `manager-demo` | `MANAGER` |
| `sara` | `member-demo` | `MEMBER` |

To skip demo setup, run `./mvnw spring-boot:run`. Registration creates members only, so start with the demo profile on a fresh database if you want to try manager operations.

### 3. Assign and complete a task

In a second terminal, sign in as both users and save their access tokens.

```bash
base=http://127.0.0.1:18089
manager=$(curl -fsS "$base/auth/login" --json '{"username":"adam","password":"manager-demo"}' | jq -er .accessToken)
member=$(curl -fsS "$base/auth/login" --json '{"username":"sara","password":"member-demo"}' | jq -er .accessToken)
```

Create a task as Adam, assign it to Sara, then complete it as Sara.

```bash
task_id=$(curl -fsS "$base/tasks" -H "Authorization: Bearer $manager" \
  --json '{"title":"Review the pull request"}' | jq -er .id)

curl -fsS "$base/tasks/$task_id/assign" -H "Authorization: Bearer $manager" \
  --json '{"username":"sara"}' | jq

curl -fsS -X POST "$base/tasks/$task_id/complete" \
  -H "Authorization: Bearer $member" | jq
```

The final response shows `"completed": true`. Try the last request with `$manager` instead of `$member`. Adam gets `403 Forbidden` because the manager role alone doesn't grant member permissions.

To stop the API, press Ctrl+C in the first terminal. Run `docker compose down` to stop PostgreSQL and keep its data for the next run.

## API reference

For protected routes, send `Authorization: Bearer <accessToken>`. Send request bodies as JSON.

| Method and path | Access | Purpose |
| --- | --- | --- |
| `GET /hello` | Public | Check that the API is running |
| `POST /auth/register` | Public | Register a member with `username` and `password` |
| `POST /auth/login` | Public | Exchange `username` and `password` for a token pair |
| `POST /auth/refresh` | Refresh token | Send `{"refreshToken":"..."}` to get a new pair |
| `GET /me` | Signed in | Get the current username |
| `GET /auth/sessions` | Signed in | List your active sessions and identify the current one |
| `DELETE /auth/sessions/{id}` | Signed in | Revoke one of your sessions by UUID |
| `POST /auth/logout` | Signed in | Revoke the current session |
| `POST /auth/logout-all` | Signed in | Revoke all your sessions |
| `POST /tasks` | Manager | Create a task with a `title` of up to 120 characters |
| `GET /tasks/unassigned` | Manager | List tasks awaiting assignment |
| `POST /tasks/{id}/assign` | Manager | Assign a task once using a member's `username` |
| `GET /tasks/mine` | Member | List your assigned tasks |
| `GET /tasks/{id}` | Assigned member | Read a task |
| `POST /tasks/{id}/complete` | Assigned member | Mark a task complete |
| `GET /users` | Manager | List accounts and roles |
| `PUT /users/{id}/roles/manager` | Manager | Grant the manager role |
| `DELETE /users/{id}/roles/manager` | Manager | Remove the manager role, keeping at least one manager |

Registration requires a username matching `[a-z][a-z0-9_]{2,49}` and a password of at least 15 Unicode code points and at most 72 UTF-8 bytes.

## How access is enforced

- **Login and refresh.** [TokenService](src/main/java/com/example/springsecurity/auth/tokens/TokenService.java) issues an RS256-signed access JWT and a single-use refresh token. Access tokens last up to five minutes by default. Refreshing replaces the pair and keeps the original seven-day session deadline. Reusing a spent refresh token revokes that session.
- **Role changes and logout.** [AccountJwtConverter](src/main/java/com/example/springsecurity/security/AccountJwtConverter.java) checks the session and loads current roles from the database on every authenticated request. Role changes and logout take effect on the next request, even with an unexpired JWT.
- **Task ownership.** [TaskService](src/main/java/com/example/springsecurity/tasks/TaskService.java) checks roles with `@PreAuthorize` and looks up a member's task by both task ID and account ID. A member requesting someone else's task gets `404`. Assigning an already assigned task returns `409`.

## Tests

Run `./mvnw test` for the MockMvc integration suite. It uses H2 and generates its own RSA keys. To run the HTTP checks against a local server with the demo accounts, use `./check-tasks.sh --running`.
