.PHONY: operation-policy-check check rust-check web-check browser-check live-browser-check agent-client-check agent-live-check shared-space-live-check install-web build migrate

# Fast local checks. CI also runs the browser, image and native protocol jobs.
check: rust-check web-check agent-client-check

rust-check:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cargo test --workspace --locked
	cargo check -p veilway-credential --no-default-features --locked

install-web:
	pnpm --dir web install --frozen-lockfile

web-check:
	pnpm --dir web format:check
	pnpm --dir web lint
	pnpm --dir web typecheck
	pnpm --dir web test
	pnpm --dir web build

browser-check:
	pnpm --dir web exec playwright install chromium
	pnpm --dir web test:e2e

live-browser-check:
	cargo build -p veilway-server --locked
	pnpm --dir web build
	pnpm --dir web exec playwright install chromium
	pnpm --dir web test:e2e:live

agent-client-check:
	VEILWAY_OPEN_BROWSER=0 node --test tools/agent-dpop-client/test/client.test.mjs tools/agent-dpop-client/test/host-client.test.mjs tools/agent-dpop-client/test/stdio.test.mjs tools/agent-dpop-client/test/login.test.mjs tools/agent-dpop-client/test/recovery.test.mjs tools/agent-dpop-client/test/cancellation.test.mjs tools/agent-dpop-client/test/long-call.test.mjs tools/agent-dpop-client/test/browser-login.test.mjs tools/agent-dpop-client/test/tunnel.test.mjs tools/agent-dpop-client/test/runtime-update.test.mjs tools/agent-dpop-client/test/ssh-tty.test.mjs tools/agent-dpop-client/test/onboard.test.mjs

CARGO ?= cargo
# Isolated high-privilege protocol controls. See docs/94-operation-policy.md.
operation-policy-check:
	@test -n "$(VEILWAY_MYSQL_BASEDIR)" && test -x "$(VEILWAY_MYSQL_BASEDIR)/bin/mysqld" || (echo "Set VEILWAY_MYSQL_BASEDIR" && exit 1)
	@test -n "$(VEILWAY_POSTGRES_BASEDIR)" && test -x "$(VEILWAY_POSTGRES_BASEDIR)/bin/initdb" || (echo "Set VEILWAY_POSTGRES_BASEDIR" && exit 1)
	@test -n "$(VEILWAY_REDIS_BASEDIR)" && test -x "$(VEILWAY_REDIS_BASEDIR)/redis-server" || (echo "Set VEILWAY_REDIS_BASEDIR" && exit 1)
	$(CARGO) build -p veilway-server --locked
	$(CARGO) test -p veilway-persistence --locked --test session_recording_contract
	$(CARGO) test -p veilway-transport --locked --test http_api ssh_interactive_tunnel
	@set -e; unset VEILWAY_TEST_TEMPLATES VEILWAY_MYSQL_SCENARIO VEILWAY_TEST_MYSQL_GUARD VEILWAY_TEST_POSTGRES_GUARD VEILWAY_TEST_REDIS_GUARD VEILWAY_TEST_HTTP_GUARD VEILWAY_TEST_SSH_GUARD; \
	for adapter in MYSQL POSTGRES REDIS HTTP SSH; do \
		echo "Testing $$adapter"; \
		env "VEILWAY_TEST_$${adapter}_GUARD=1" node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs; \
	done; \
	VEILWAY_TEST_MYSQL_GUARD=1 VEILWAY_TEST_TEMPLATES=1 node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs; \
	export VEILWAY_MYSQL_SCENARIO=revocations VEILWAY_TEST_MYSQL_SHARED=1 VEILWAY_TEST_MYSQL_REVOKE=1; \
	unset VEILWAY_TEST_MYSQL_ACCOUNT_REVOKE VEILWAY_TEST_MYSQL_RUNTIME_REVOKE VEILWAY_TEST_MYSQL_REVOCATION_MATRIX; \
	VEILWAY_TEST_MYSQL_REVOCATION_MATRIX=1 node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs; \
	VEILWAY_TEST_MYSQL_ACCOUNT_REVOKE=1 VEILWAY_TEST_MYSQL_RUNTIME_REVOKE=1 node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs

.PHONY: mysql-demo mysql-benchmark mysql-soak
mysql-demo:
	$(CARGO) build -p veilway-server --locked
	pnpm --dir web build
	VEILWAY_MYSQL_SCENARIO=demo VEILWAY_TEST_MYSQL_GUARD=1 VEILWAY_TEST_MYSQL_WEB=1 VEILWAY_TEST_SCREENSHOTS="$(CURDIR)/target/mysql-demo" node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs

mysql-benchmark:
	$(CARGO) build -p veilway-server --release --locked
	VEILWAY_SERVER_BIN="$(CURDIR)/target/release/veilway-server" VEILWAY_MYSQL_SCENARIO=benchmark VEILWAY_TEST_MYSQL_GUARD=1 node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs

mysql-soak:
	$(CARGO) build -p veilway-server --release --locked
	unset VEILWAY_TEST_HTTP_GUARD VEILWAY_TEST_SSH_GUARD VEILWAY_TEST_POSTGRES_GUARD VEILWAY_TEST_MYSQL_WEB; \
	VEILWAY_SERVER_BIN="$(CURDIR)/target/release/veilway-server" VEILWAY_MYSQL_SCENARIO=soak VEILWAY_TEST_MYSQL_GUARD=1 node tools/agent-dpop-client/test/mysql-tunnel-fixture-live.mjs

agent-live-check:
	cargo build -p veilway-server --locked
	node tools/agent-dpop-client/test/gateway-live.mjs

# Fresh local accounts, native HTTP and real member MCP read/write calls.
shared-space-live-check:
	cargo build --locked -p veilway-server --bin veilway-server
	node tools/agent-dpop-client/test/shared-space-live.mjs

build:
	pnpm --dir web build
	cargo build -p veilway-server --release --locked

# VEILWAY_DATABASE_URL must be supplied by the operator; no API listener starts.
migrate:
	cargo run -p veilway-server --locked -- --migrate
