.PHONY: check rust-check web-check browser-check live-browser-check agent-client-check agent-live-check shared-space-live-check install-web build migrate

# Kept identical to CI so a developer can reproduce the default gate locally.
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
