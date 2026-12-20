//! Plain-language sentences for the `integration` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "integration" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "integration" {
        return None;
    }
    None
}
