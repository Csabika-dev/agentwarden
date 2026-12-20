//! Plain-language sentences for the `expect` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "expect" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "expect" {
        return None;
    }
    None
}
