//! Plain-language sentences for the events of the changes feature. Tried before the
//! generic wording in humanize.rs. Return None for events this feature does not own.
use crate::event::Event;

pub fn sentence(_e: &Event) -> Option<String> {
    None
}

pub fn tone(_e: &Event) -> Option<&'static str> {
    None
}
