//! Plain-language sentences for the `guard` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "guard" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "guard" {
        return None;
    }
    None
}
