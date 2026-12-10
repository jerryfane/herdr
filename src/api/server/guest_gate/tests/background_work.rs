//! Guests never see the owner's background work.

use super::*;

#[test]
fn a_guests_view_of_the_agent_leaves_out_its_background_work() {
    let agent: AgentInfo = serde_json::from_value(json!({
        "terminal_id": "t1", "agent_status": "idle", "workspace_id": "w1",
        "tab_id": "w1:t1", "pane_id": "w1:p1", "focused": false, "revision": 1,
        "agent": "omp",
        "background_work": {"subagents": 2, "reviews": 1, "ci_checks": 1},
    }))
    .expect("agent with background work");
    assert!(agent.background_work.is_some());

    let view = guest_view(&agent, true);
    assert_eq!(view["agent"], "omp");
    assert!(view.get("background_work").is_none(), "{view}");
}
