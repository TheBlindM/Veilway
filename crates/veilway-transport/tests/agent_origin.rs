//! Exercise the public constructor used by embedders as well as the server.
#[path = "support/agent_identity.rs"]
mod agent_identity;

use veilway_domain::DpopReplayPolicy;
use veilway_transport::agent_auth::AgentAuth;

#[test]
fn public_origin_rejects_raw_paths_even_when_url_parsing_removes_dot_segments() {
    for origin in [
        "https://gateway.test/a/..",
        "https://gateway.test/a/../",
        "https://gateway.test/.",
        "https://gateway.test/%2e",
        "https://gateway.test/a/%2E%2E",
        "https://gateway.test/nonroot",
    ] {
        assert!(
            AgentAuth::new(
                agent_identity::token_service(agent_identity::AUDIENCE),
                origin.into(),
                30,
                DpopReplayPolicy::default()
            )
            .is_err(),
            "accepted origin with raw path: {origin}"
        );
    }
    for origin in ["https://gateway.test", "https://gateway.test/"] {
        let auth = AgentAuth::new(
            agent_identity::token_service(agent_identity::AUDIENCE),
            origin.into(),
            30,
            DpopReplayPolicy::default(),
        )
        .expect("origin with no path or root path");
        assert_eq!(auth.public_origin(), "https://gateway.test");
    }
}
