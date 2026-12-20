//! Plain-language sentences for the `review` events.
use crate::event::Event;

pub fn sentence(e: &Event) -> Option<String> {
    if e.category != "review" {
        return None;
    }
    None
}

pub fn tone(e: &Event) -> Option<&'static str> {
    if e.category != "review" {
        return None;
    }
    None
}
