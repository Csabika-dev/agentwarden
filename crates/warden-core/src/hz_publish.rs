//! Plain-language sentences for the `publish` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "publish" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "publish" {
        return None;
    }
    None
}
