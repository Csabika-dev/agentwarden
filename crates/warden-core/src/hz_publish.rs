//! Plain-language sentences for the `publish` events (the publish guard, wardend/src/publish.rs).
//!
//! Events, all with names the daemon checked itself:
//! - `publish.learned`   resource: the project folder; details {destination, shown, from: "guard"|"sandbox"}
//! - `publish.forgotten` resource: the project folder; details {destination (null: all), removed}
//! - `publish.not_saved` details {error}
//! - `publish.asks_again` details {removed}: once, after an update from 0.2.1 or older
//!
//! The questions themselves are Guard mode's (`guard.check` with advice from "publish").
use crate::event::Event;
use crate::humanize::ds;

fn folder(e: &Event) -> String {
    let f: String = e.resource.as_deref().unwrap_or("").chars().filter(|c| !c.is_control()).take(160).collect();
    if f.is_empty() { "a project".into() } else { format!("the project {f}") }
}

fn shown(e: &Event) -> String {
    let s = ds(e, "shown").or_else(|| ds(e, "destination")).unwrap_or_default();
    let s: String = s.chars().filter(|c| !c.is_control()).take(160).collect();
    if s.is_empty() { "a destination".into() } else { s }
}

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "publish" {
        return None;
    }
    Some(match e.action.as_str() {
        "publish.learned" => format!(
            "You allowed sending {} to {}. It no longer counts as a new destination for this project (forced pushes and publishing still ask); you can take that back under Settings.",
            e.resource.as_deref().filter(|r| !r.is_empty()).map(|r| r.chars().filter(|c| !c.is_control()).take(160).collect::<String>()).unwrap_or_else(|| "this project".into()),
            shown(e)
        ),
        "publish.forgotten" if ds(e, "destination").is_none() => format!("You removed every destination you had allowed for {}. Pushes there ask again.", folder(e)),
        "publish.forgotten" => format!("You removed {} from the destinations allowed for {}. Pushes there ask again.", shown(e), folder(e)),
        "publish.asks_again" => {
            let n = e.details.get("removed").and_then(serde_json::Value::as_u64).unwrap_or(0);
            let (forgot, next) = if n == 1 { ("the one saved address".into(), "The next push there asks") } else { (format!("the {n} saved addresses"), "The next push to each of them asks") };
            format!("Before this update AgentWarden also remembered an address when you said no to a push. It cannot tell afterwards which answer was a no, so it forgot {forgot}. {next} once more.")
        }
        "publish.not_saved" => "AgentWarden could not save the destinations you allowed. They count until it restarts, then pushes there ask again.".into(),
        _ => return None,
    })
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "publish" {
        return None;
    }
    Some(match e.action.as_str() {
        "publish.not_saved" => "warning",
        _ => "info",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(action: &str, resource: Option<&str>, details: serde_json::Value) -> Event {
        serde_json::from_value(serde_json::json!({
            "seq": 1, "id": "e1", "ts": "2026-12-21T10:00:00Z", "sandbox_id": null, "os": "windows", "category": "publish", "action": action,
            "resource": resource, "result": "ok", "severity": "info", "source": "daemon", "details": details, "prev_hash": "", "hash": ""
        }))
        .unwrap()
    }

    #[test]
    fn sentences_name_the_destination_and_how_to_take_it_back() {
        let s = sentence(&ev("publish.learned", Some("C:\\code\\shop"), serde_json::json!({ "destination": "github.com/me/x", "shown": "github.com/me/x", "from": "guard" }))).unwrap();
        assert_eq!(s, "You allowed sending C:\\code\\shop to github.com/me/x. It no longer counts as a new destination for this project (forced pushes and publishing still ask); you can take that back under Settings.");
        let s = sentence(&ev("publish.forgotten", Some("C:\\code\\shop"), serde_json::json!({ "destination": null, "removed": 2 }))).unwrap();
        assert!(s.starts_with("You removed every destination"), "{s}");
        let s = sentence(&ev("publish.asks_again", None, serde_json::json!({ "removed": 3 }))).unwrap();
        assert!(s.ends_with("so it forgot the 3 saved addresses. The next push to each of them asks once more."), "{s}");
        let s = sentence(&ev("publish.asks_again", None, serde_json::json!({ "removed": 1 }))).unwrap();
        assert!(s.ends_with("so it forgot the one saved address. The next push there asks once more."), "{s}");
        assert!(sentence(&ev("publish.other", None, serde_json::json!({}))).is_none());
        assert_eq!(tone(&ev("publish.not_saved", None, serde_json::json!({}))), Some("warning"));
    }
}
