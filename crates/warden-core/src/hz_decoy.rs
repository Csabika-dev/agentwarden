//! Plain-language sentences for the `decoy` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "decoy" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "decoy" {
        return None;
    }
    None
}
