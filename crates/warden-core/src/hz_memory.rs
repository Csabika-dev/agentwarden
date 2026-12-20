//! Plain-language sentences for the `memory` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "memory" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "memory" {
        return None;
    }
    None
}
