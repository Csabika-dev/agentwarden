//! Plain-language sentences for the `runlater` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "runlater" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "runlater" {
        return None;
    }
    None
}
