//! Plain-language sentences for the `anomaly` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "anomaly" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "anomaly" {
        return None;
    }
    None
}
