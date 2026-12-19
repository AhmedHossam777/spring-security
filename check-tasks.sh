#!/usr/bin/env bash
set -eu
cd -- "$(dirname -- "$0")"
base=http://127.0.0.1:18089

# Reuse a running demo, or start one just for these checks.
demo_ready() {
    [[ $(curl -fs --max-time 2 "$base/hello") == "Task Manager is running" ]]
}

if ! demo_ready; then
    mvn -q -DskipTests package >&2
    java -jar target/spring-security-0.0.1-SNAPSHOT.jar >target/check-tasks.log 2>&1 &
    server_pid=$!
    trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true' EXIT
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

task_status() {
    curl -sS --max-time 10 -o /dev/null -w '%{http_code}\n' "$@"
}

task_status "$base/hello"
task_status "$base/me"
task_status -u sara:wrong "$base/me"
task_status -u sara:member-demo "$base/me"
task_status -u sara:member-demo "$base/tasks/unassigned"
task_status -u adam:manager-demo "$base/tasks/unassigned"
