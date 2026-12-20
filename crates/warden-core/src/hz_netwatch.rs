//! Plain-language sentences for the `netwatch` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "netwatch" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "netwatch" {
        return None;
    }
    None
}
