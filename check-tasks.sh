#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
base=http://127.0.0.1:18089
workdir=$(mktemp -d)
cookie_jar=$workdir/cookies
server_pid=

cleanup() {
    if [[ -n $server_pid ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf -- "$workdir"
}
trap cleanup EXIT

# Reuse a running demo, or start one just for these checks.
demo_ready() {
    [[ $(curl -fs --max-time 2 "$base/hello") == "Task Manager is running" ]]
}

if ! demo_ready; then
    # Isolate the demo accounts and signing keys from the local application.
    ./mvnw -q test-compile dependency:build-classpath -DexcludeArtifactIds=spring-boot-devtools \
        -Dmdep.outputFile=target/demo-classpath >&2
    classpath="$PWD/target/classes:$(cat target/demo-classpath)"
    mkdir "$workdir/.keys"
    openssl genpkey -quiet -algorithm RSA -out "$workdir/.keys/access-private.pem"
    openssl pkey -in "$workdir/.keys/access-private.pem" -pubout -out "$workdir/.keys/access-public.pem"
    (
        cd "$workdir"
        exec java -cp "$classpath" com.example.springsecurity.SpringSecurityApplication \
            --spring.profiles.active=demo \
            '--spring.datasource.url=jdbc:h2:mem:demo;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_ON_EXIT=FALSE' \
            --spring.datasource.username=sa --spring.datasource.password=
    ) >target/check-tasks.log 2>&1 &
    server_pid=$!
    for attempt in {1..60}; do
        demo_ready && break
        if ! kill -0 "$server_pid" 2>/dev/null || (( attempt == 60 )); then
            echo "Could not start the demo on $base" >&2
            tail -30 target/check-tasks.log >&2
            exit 1
        fi
        sleep 0.5
    done
fi

check_status() {
    local expected=$1 actual
    shift
    actual=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' "$@")
    printf '%s\n' "$actual"
    if [[ $actual != "$expected" ]]; then
        echo "Expected HTTP $expected, got $actual" >&2
        exit 1
    fi
}

login() {
    curl -fsS --max-time 10 "${csrf[@]}" --json "$1" "$base/auth/login" |
        jq -er '.accessToken | select(type == "string" and length > 0)' || {
            echo "Login failed. If the app is already running, check that it has the demo accounts." >&2
            return 1
        }
}

check_status 200 "$base/hello"
check_status 401 "$base/me"
token=$(curl -fsS --max-time 10 -c "$cookie_jar" "$base/auth/csrf")
csrf=(-b "$cookie_jar" -H "X-XSRF-TOKEN: $token")
check_status 401 "${csrf[@]}" --json '{"username":"sara","password":"wrong"}' "$base/auth/login"

# The demo profile seeds these accounts on an empty database.
member=$(login '{"username":"sara","password":"member-demo"}')
manager=$(login '{"username":"adam","password":"manager-demo"}')
check_status 200 -H @- "$base/me" <<< "Authorization: Bearer $member"
check_status 403 -H @- "$base/tasks/unassigned" <<< "Authorization: Bearer $member"
check_status 200 -H @- "$base/tasks/unassigned" <<< "Authorization: Bearer $manager"
