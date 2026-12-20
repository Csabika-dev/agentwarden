//! Plain-language sentences for the `trust` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "trust" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "trust" {
        return None;
    }
    None
}
