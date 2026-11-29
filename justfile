fmt:
    cargo fmt --all

lint:
    cargo clippy --workspace --all-targets --locked -- -D warnings

test:
    cargo test --workspace --locked --no-fail-fast
    cargo test --release -p jaunt-ca --locked

deny:
    cargo deny check

boundaries:
    scripts/check-boundaries.sh

ci:
    cargo fmt --all --check
    just lint
    just test
    just deny
    just boundaries

fuzz-run target seconds:
    test -n "$(ls fuzz/seeds/{{target}} 2>/dev/null)" || { echo "fuzz target {{target}} has no seeds in fuzz/seeds"; exit 1; }
    mkdir -p fuzz/corpus/{{target}}
    CARGO_INCREMENTAL=0 cargo +nightly fuzz run {{target}} fuzz/corpus/{{target}} fuzz/seeds/{{target}} -- -max_total_time={{seconds}} -timeout=10 -rss_limit_mb=2048

fuzz-smoke:
    targets="$(cargo +nightly fuzz list)" && test -n "$targets" && for target in $targets; do just fuzz-run "$target" 60 || exit 1; done

installer-containers:
    scripts/test-installer.sh debian:12 debian:13 rockylinux:9

ssh-containers *images="debian:13 rockylinux:9":
    scripts/test-ssh-bridge.sh {{images}}

host-users-containers *images:
    scripts/test-host-users.sh {{images}}

e2e *images:
    python3 e2e/run.py {{images}}

e2e-rotation:
    python3 e2e/run.py --rotation debian:13

e2e-kube:
    python3 e2e/run.py --kube debian:13

e2e-db:
    python3 e2e/run.py --db debian:13

e2e-systemd *images:
    python3 e2e/run.py --systemd {{images}}

e2e-web:
    python3 e2e/run.py --web

e2e-down:
    python3 e2e/run.py --down

kube-stand command="up" *args:
    scripts/kube-stand.sh {{command}} {{args}}

s3-tests:
    scripts/test-s3.sh

pg-migrations:
    : "${DATABASE_URL:?DATABASE_URL is required}"; for file in crates/jaunt-store/migrations/*.sql; do psql "$DATABASE_URL" -1 -v ON_ERROR_STOP=1 -q -f "$file" || exit 1; done

image:
    scripts/build-image.sh image

image-binaries:
    scripts/build-image.sh binaries
