.PHONY: check rust-check web-check browser-check live-browser-check agent-client-check agent-live-check install-web build migrate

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
	VEILWAY_OPEN_BROWSER=0 node --test tools/agent-dpop-client/test/client.test.mjs tools/agent-dpop-client/test/stdio.test.mjs tools/agent-dpop-client/test/login.test.mjs tools/agent-dpop-client/test/recovery.test.mjs tools/agent-dpop-client/test/cancellation.test.mjs tools/agent-dpop-client/test/long-call.test.mjs tools/agent-dpop-client/test/browser-login.test.mjs

agent-live-check:
	cargo build -p veilway-server --locked
	node tools/agent-dpop-client/test/gateway-live.mjs
	docker pull postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24
	VEILWAY_LIVE_POSTGRES=1 node tools/agent-dpop-client/test/gateway-live.mjs

build:
	pnpm --dir web build
	cargo build -p veilway-server --release --locked

# VEILWAY_DATABASE_URL must be supplied by the operator; no API listener starts.
migrate:
	cargo run -p veilway-server --locked -- --migrate
