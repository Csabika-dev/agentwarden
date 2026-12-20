//! Plain-language sentences for the `auditcheck` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "auditcheck" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "auditcheck" {
        return None;
    }
    None
}
