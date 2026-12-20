//! Plain-language sentences for the `update` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "update" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "update" {
        return None;
    }
    None
}
