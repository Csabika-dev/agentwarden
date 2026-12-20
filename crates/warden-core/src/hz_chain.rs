//! Plain-language sentences for the `chain` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "chain" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "chain" {
        return None;
    }
    None
}
