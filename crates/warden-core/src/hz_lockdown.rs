//! Plain-language sentences for the `lockdown` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "lockdown" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "lockdown" {
        return None;
    }
    None
}
