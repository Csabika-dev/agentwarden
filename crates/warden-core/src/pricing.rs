//! USD per million tokens (Anthropic first-party list prices, checked on 2026-12-23).
//! A model that is not in the table is never priced as $0: `cost_of` bills it at
//! the most expensive rate in the table and reports `price_known = false`, so the
//! budget fails closed instead of open.

/// The Claude model AgentWarden uses unless the person picks another one: for the built-in
/// agent, for Claude Code in a sandbox, for the alert watcher and for permission suggestions.
/// The dashboard and the built-in agent name it too; a test in wardend keeps them the same.
pub const DEFAULT_MODEL: &str = "claude-opus-5-6";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Price {
    pub input: f64,
    pub output: f64,
    /// Prompt tokens the provider reads from its cache.
    pub cache_read: f64,
}

/// (model id, input $/MTok, output $/MTok). Dated snapshots ("<id>-YYYYMMDD") match their base id.
const TABLE: &[(&str, f64, f64)] = &[
    ("claude-fable-5-2", 8.0, 40.0),
    ("claude-mythos-5-2", 8.0, 40.0),
    ("claude-fable-5-1", 10.0, 50.0),
    ("claude-mythos-5-1", 10.0, 50.0),
    ("claude-fable-5", 10.0, 50.0),
    ("claude-mythos-5", 10.0, 50.0),
    ("claude-opus-5-6", 4.0, 20.0),
    ("claude-opus-5-5", 4.0, 20.0),
    ("claude-opus-5", 5.0, 25.0),
    ("claude-opus-4-8", 5.0, 25.0),
    ("claude-opus-4-7", 5.0, 25.0),
    ("claude-opus-4-6", 5.0, 25.0),
    ("claude-opus-4-5", 5.0, 25.0),
    ("claude-sonnet-5-6", 2.0, 10.0),
    ("claude-sonnet-5-5", 2.0, 10.0),
    ("claude-sonnet-5", 2.0, 10.0),
    ("claude-sonnet-4-6", 3.0, 15.0),
    ("claude-haiku-5-5", 0.10, 0.50),
    ("claude-haiku-4-5", 1.0, 5.0),
];

/// Models whose rate rises once the prompt (input + cache reads + cache writes) exceeds a threshold.
const LONG_CONTEXT: &[(&str, u64, f64, f64)] = &[("claude-haiku-5-5", 100_000, 0.50, 2.50)];

/// Models that read at most 200,000 tokens at once. The others in the table read a million.
const SMALL_WINDOW: &[&str] = &["claude-opus-4-5", "claude-haiku-4-5"];

/// What a cache read costs as a share of the input rate, for the models where it is less than the
/// usual tenth ([`CACHE_READ_SHARE`]).
const CACHE_READ: &[(&str, f64)] = &[
    ("claude-fable-5-2", 0.025),
    ("claude-mythos-5-2", 0.025),
    ("claude-fable-5-1", 0.025),
    ("claude-mythos-5-1", 0.025),
    ("claude-opus-5-6", 0.05),
    ("claude-opus-5-5", 0.05),
    ("claude-sonnet-5-6", 0.05),
    ("claude-sonnet-5-5", 0.05),
];

/// The usual price of a cache read, and the highest share any model in the table has.
const CACHE_READ_SHARE: f64 = 0.1;

/// Models that can answer in fast mode (`speed: "fast"`), at twice the price.
const FAST_MODE: &[&str] = &["claude-fable-5-2", "claude-mythos-5-2", "claude-opus-5-6", "claude-opus-5-5", "claude-opus-5"];

/// The models that the provider's server-side `fallbacks: "default"` (beta
/// `server-side-fallback-2026-07-01`) may go on with, per requested model. It picks one of them by
/// the category of the refusal, and only one; which one is not published, so callers must assume
/// the most expensive. An empty list means the model has no server-side fallback and runs alone.
/// Models missing here are unknown: budget their fallback at `max_price()`.
const DEFAULT_FALLBACKS: &[(&str, &[&str])] = &[
    ("claude-fable-5-2", &["claude-opus-4-8", "claude-opus-5", "claude-fable-5-1"]),
    ("claude-mythos-5-2", &["claude-opus-4-8", "claude-opus-5", "claude-fable-5-1"]),
    ("claude-fable-5-1", &["claude-opus-4-8", "claude-opus-5"]),
    ("claude-mythos-5-1", &["claude-opus-4-8", "claude-opus-5"]),
    ("claude-fable-5", &["claude-opus-4-8", "claude-opus-5"]),
    ("claude-mythos-5", &["claude-opus-4-8", "claude-opus-5"]),
    ("claude-opus-5-6", &["claude-opus-4-8", "claude-opus-5", "claude-opus-5-5"]),
    ("claude-opus-5-5", &["claude-opus-4-8", "claude-opus-5"]),
    ("claude-opus-5", &["claude-opus-4-8"]),
    ("claude-sonnet-5-6", &["claude-sonnet-5", "claude-sonnet-5-5"]),
    ("claude-sonnet-5-5", &["claude-sonnet-5"]),
    ("claude-haiku-5-5", &[]),
    ("claude-opus-4-8", &[]),
    ("claude-opus-4-7", &[]),
    ("claude-opus-4-6", &[]),
    ("claude-opus-4-5", &[]),
    ("claude-sonnet-5", &[]),
    ("claude-sonnet-4-6", &[]),
    ("claude-haiku-4-5", &[]),
];

/// The models one of which may go on for `model` with `fallbacks: "default"`, or None if unknown.
pub fn default_fallback_targets(model: &str) -> Option<&'static [&'static str]> {
    lookup(DEFAULT_FALLBACKS, model, |e| e.0).map(|(_, t)| *t)
}

/// Whether `model` may run in fast mode. A model that is not in the price table might.
pub fn may_run_fast(model: &str) -> bool {
    lookup(FAST_MODE, model, |id| id).is_some() || price(model).is_none()
}

/// The most tokens a prompt of `model` can be billed for: its context window. The provider refuses
/// a longer one. A model that is not in the table counts as one of those that read the most.
pub fn context_window(model: &str) -> u64 {
    if lookup(SMALL_WINDOW, model, |id| id).is_some() { 200_000 } else { 1_000_000 }
}

/// The length of a prompt, in tokens, above which `model` costs more per token. Most have none.
pub fn long_prompt_from(model: &str) -> Option<u64> {
    lookup(LONG_CONTEXT, model, |e| e.0).map(|e| e.1)
}

/// Whether both names stand for the same model: the same id, or one a dated snapshot of the other.
pub fn same_model(a: &str, b: &str) -> bool {
    names(a, b) || names(b, a)
}

/// Whether `model` is this id, or the id followed by a dated snapshot suffix ("-YYYYMMDD").
fn names(id: &str, model: &str) -> bool {
    let is_snapshot = |rest: &str| rest.len() == 8 && rest.bytes().all(|b| b.is_ascii_digit());
    model == id || model.strip_prefix(id).and_then(|r| r.strip_prefix('-')).is_some_and(is_snapshot)
}

/// The entry of `model`. A name that no id covers (e.g. a newer "claude-opus-5-7") is unknown
/// rather than silently priced as its family.
fn lookup<'a, T>(table: &'a [T], model: &str, id: impl Fn(&T) -> &str) -> Option<&'a T> {
    table.iter().find(|e| names(id(e), model))
}

/// Price per cached prompt token: a share of the input rate that depends on the model.
fn cache_read_price(model: &str, input: f64) -> f64 {
    input * lookup(CACHE_READ, model, |e| e.0).map_or(CACHE_READ_SHARE, |e| e.1)
}

/// Base (short-prompt) price of a model, or None if the model is not in the table.
pub fn price(model: &str) -> Option<Price> {
    lookup(TABLE, model, |e| e.0).map(|(_, i, o)| Price { input: *i, output: *o, cache_read: cache_read_price(model, *i) })
}

/// Price that applies to a prompt of `prompt_tokens` tokens (long-context tiers included).
pub fn price_for_prompt(model: &str, prompt_tokens: u64) -> Option<Price> {
    let base = price(model)?;
    match lookup(LONG_CONTEXT, model, |e| e.0) {
        Some((_, threshold, i, o)) if prompt_tokens > *threshold => Some(Price { input: *i, output: *o, cache_read: cache_read_price(model, *i) }),
        _ => Some(base),
    }
}

/// Highest input, output and cache read rate anywhere in the table. Used for models we cannot price.
pub fn max_price() -> Price {
    let rows = TABLE.iter().map(|(_, i, o)| (*i, *o)).chain(LONG_CONTEXT.iter().map(|(_, _, i, o)| (*i, *o)));
    rows.fold(Price { input: 0.0, output: 0.0, cache_read: 0.0 }, |acc, (i, o)| Price {
        input: acc.input.max(i),
        output: acc.output.max(o),
        cache_read: acc.cache_read.max(i * CACHE_READ_SHARE),
    })
}

/// Token counts of one response.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Tokens {
    pub input: u64,
    pub output: u64,
    /// Cache writes with the default 5-minute TTL (1.25x input).
    pub cache_write_5m: u64,
    /// Cache writes with the 1-hour TTL (2x input).
    pub cache_write_1h: u64,
    /// Cache reads (0.1x input or less, depending on the model).
    pub cache_read: u64,
    /// Fast mode (`speed: "fast"`) bills at 2x.
    pub fast: bool,
    /// US-only inference (`inference_geo: "us"`) bills every token at 1.1x.
    pub us_only: bool,
}

/// Price multiplier of US-only inference.
pub const US_ONLY_MULTIPLIER: f64 = 1.1;

impl Tokens {
    pub fn prompt(&self) -> u64 {
        self.input.saturating_add(self.cache_read).saturating_add(self.cache_write_5m).saturating_add(self.cache_write_1h)
    }
}

fn apply(p: Price, t: &Tokens) -> f64 {
    let fast = if t.fast { 2.0 } else { 1.0 };
    let geo = if t.us_only { US_ONLY_MULTIPLIER } else { 1.0 };
    let mult = fast * geo;
    let usd = t.input as f64 * p.input
        + t.output as f64 * p.output
        + t.cache_write_5m as f64 * p.input * 1.25
        + t.cache_write_1h as f64 * p.input * 2.0
        + t.cache_read as f64 * p.cache_read;
    usd * mult / 1_000_000.0
}

/// Cost of one response in USD and whether the model's price is known.
/// Unknown models are billed at `max_price()`, never at $0.
pub fn cost_of(model: &str, t: &Tokens) -> (f64, bool) {
    match price_for_prompt(model, t.prompt()) {
        Some(p) => (apply(p, t), true),
        None => (apply(max_price(), t), false),
    }
}

/// Cost of `t` at the most expensive rate in the table (worst case for an unknown or fallback model).
pub fn cost_at_max(t: &Tokens) -> f64 {
    apply(max_price(), t)
}

/// Cost of one response. Cache writes bill at 1.25x input, cache reads at the model's own rate.
/// Returns None for unknown models; prefer `cost_of`, which fails closed.
pub fn cost(model: &str, input: u64, output: u64, cache_write: u64, cache_read: u64) -> Option<f64> {
    let t = Tokens { input, output, cache_write_5m: cache_write, cache_read, ..Default::default() };
    price_for_prompt(model, t.prompt()).map(|p| apply(p, &t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_and_snapshots() {
        assert_eq!(price("claude-fable-5-1").unwrap().input, 10.0);
        assert_eq!(price("claude-fable-5-2").unwrap().input, 8.0);
        assert_eq!(price("claude-opus-4-5-20251101").unwrap().output, 25.0);
        assert!(price("claude-opus-4-1").is_none());
        assert_eq!((price("claude-opus-5-6").unwrap().input, price("claude-opus-5-6").unwrap().output), (4.0, 20.0));
        assert_eq!((price("claude-sonnet-5-6").unwrap().input, price("claude-sonnet-5-6").unwrap().output), (2.0, 10.0));
        assert!(price("claude-opus-5-55").is_none());
        assert!(price("claude-opus-5-7").is_none());
        assert!(price("claude-opus-5-fast").is_none());
        assert_eq!(price("claude-opus-5-20260101").unwrap().input, 5.0);
        assert!(price("").is_none());
    }

    #[test]
    fn unknown_model_is_never_free() {
        let t = Tokens { input: 1_000_000, output: 1_000_000, ..Default::default() };
        let (usd, known) = cost_of("claude-opus-4-1", &t);
        assert!(!known);
        let m = max_price();
        assert_eq!((m.input, m.output, m.cache_read), (10.0, 50.0, 1.0));
        assert!((usd - 60.0).abs() < 1e-9);
        // and an unknown model always costs at least as much as any known one, cached or not
        let cached = Tokens { cache_read: 1_000_000, ..Default::default() };
        for (id, _, _) in TABLE {
            assert!(cost_of(id, &t).0 <= usd + 1e-9, "{id}");
            assert!(cost_of(id, &cached).0 <= cost_of("claude-opus-4-1", &cached).0 + 1e-9, "{id}");
        }
    }

    #[test]
    fn fast_cache_and_long_context() {
        let t = Tokens { input: 1_000_000, ..Default::default() };
        assert!((cost_of("claude-opus-5-5", &t).0 - 4.0).abs() < 1e-9);
        assert!((cost_of("claude-opus-5-5", &Tokens { fast: true, ..t }).0 - 8.0).abs() < 1e-9);
        let c = Tokens { cache_write_5m: 1_000_000, cache_write_1h: 1_000_000, cache_read: 1_000_000, ..Default::default() };
        assert!((cost_of("claude-opus-5-5", &c).0 - (5.0 + 8.0 + 0.2)).abs() < 1e-9);
        // Haiku 5.5: prompts above 100K tokens bill at the higher tier.
        let small = Tokens { input: 100_000, output: 1_000_000, ..Default::default() };
        let big = Tokens { input: 100_001, output: 1_000_000, ..Default::default() };
        assert!((cost_of("claude-haiku-5-5", &small).0 - (0.01 + 0.5)).abs() < 1e-9);
        assert!((cost_of("claude-haiku-5-5", &big).0 - (100_001.0 * 0.5 / 1e6 + 2.5)).abs() < 1e-9);
        assert_eq!(cost("claude-opus-5-5", 1_000_000, 0, 0, 0), Some(4.0));
        // US-only inference: 1.1x on top of everything else.
        assert!((cost_of("claude-opus-5-5", &Tokens { us_only: true, ..t }).0 - 4.4).abs() < 1e-9);
        assert!((cost_of("claude-opus-5-5", &Tokens { us_only: true, fast: true, ..t }).0 - 8.8).abs() < 1e-9);
    }

    #[test]
    fn a_cache_read_has_the_price_of_its_model() {
        let read = |model: &str| cost_of(model, &Tokens { cache_read: 1_000_000, ..Default::default() }).0;
        for (model, usd) in [
            ("claude-fable-5-2", 0.20), ("claude-fable-5-1", 0.25), ("claude-fable-5", 1.00),
            ("claude-opus-5-6", 0.20), ("claude-opus-5-5", 0.20), ("claude-opus-5", 0.50), ("claude-opus-4-8", 0.50),
            ("claude-sonnet-5-6", 0.10), ("claude-sonnet-5-5", 0.10), ("claude-sonnet-5", 0.20), ("claude-sonnet-4-6", 0.30),
            ("claude-haiku-4-5", 0.10), ("claude-opus-5-6-20261201", 0.20),
        ] {
            assert!((read(model) - usd).abs() < 1e-9, "{model}: {}", read(model));
        }
        // Haiku 5.5 reads a long prompt at a tenth of its higher rate
        let short = Tokens { cache_read: 100_000, ..Default::default() };
        let long = Tokens { cache_read: 200_000, ..Default::default() };
        assert!((cost_of("claude-haiku-5-5", &short).0 - 0.001).abs() < 1e-9);
        assert!((cost_of("claude-haiku-5-5", &long).0 - 0.01).abs() < 1e-9);
        for (id, share) in CACHE_READ {
            assert!(price(id).is_some() && *share < CACHE_READ_SHARE, "{id}");
        }
    }

    #[test]
    fn fast_mode_and_names_of_the_same_model() {
        for id in FAST_MODE {
            assert!(price(id).is_some(), "{id}");
        }
        assert!(may_run_fast("claude-opus-5-6") && may_run_fast("claude-opus-5-5-20261201") && may_run_fast("claude-opus-7"));
        for id in ["claude-opus-4-8", "claude-opus-4-6", "claude-fable-5-1", "claude-sonnet-5-6", "claude-haiku-5-5"] {
            assert!(!may_run_fast(id), "{id}");
        }
        assert!(same_model("claude-opus-5-5", "claude-opus-5-5-20261201") && same_model("claude-opus-5-5-20261201", "claude-opus-5-5"));
        assert!(same_model("mystery-1", "mystery-1"));
        assert!(!same_model("claude-opus-5", "claude-opus-5-5") && !same_model("claude-opus-5-5-20261201", "claude-opus-5-5-20261202"));
    }

    #[test]
    fn a_prompt_is_at_most_as_long_as_the_model_can_read() {
        for id in SMALL_WINDOW {
            assert!(price(id).is_some(), "{id}");
        }
        assert_eq!((context_window("claude-haiku-4-5-20251001"), context_window("claude-opus-4-5")), (200_000, 200_000));
        assert_eq!((context_window(DEFAULT_MODEL), context_window("claude-haiku-5-5"), context_window("mystery-1")), (1_000_000, 1_000_000, 1_000_000));
        assert_eq!((long_prompt_from("claude-haiku-5-5"), long_prompt_from(DEFAULT_MODEL)), (Some(100_000), None));
        assert_eq!(Tokens { input: u64::MAX, cache_read: 1, ..Default::default() }.prompt(), u64::MAX);
    }

    #[test]
    fn the_default_model_is_priced_and_its_fallbacks_known() {
        assert!(price(DEFAULT_MODEL).is_some());
        assert!(default_fallback_targets(DEFAULT_MODEL).is_some_and(|t| !t.is_empty()));
    }

    #[test]
    fn default_fallback_targets_are_priced() {
        assert_eq!(default_fallback_targets("claude-opus-5-6"), Some(&["claude-opus-4-8", "claude-opus-5", "claude-opus-5-5"][..]));
        assert_eq!(default_fallback_targets("claude-sonnet-5-6"), Some(&["claude-sonnet-5", "claude-sonnet-5-5"][..]));
        assert!(default_fallback_targets("claude-fable-5-2").unwrap().contains(&"claude-fable-5-1"));
        assert_eq!(default_fallback_targets("claude-opus-5-5"), Some(&["claude-opus-4-8", "claude-opus-5"][..]));
        assert_eq!(default_fallback_targets("claude-sonnet-5-5-20261001"), Some(&["claude-sonnet-5"][..]));
        assert_eq!(default_fallback_targets("claude-haiku-5-5"), Some(&[][..]));
        assert!(default_fallback_targets("mystery-1").is_none());
        // a model that is missing here would be counted with a fallback at the highest price
        for (id, _, _) in TABLE {
            assert!(default_fallback_targets(id).is_some(), "{id}");
        }
        // every target must itself be priced, or budgeting with it would fall back to max_price anyway
        for (_, targets) in DEFAULT_FALLBACKS {
            for t in *targets {
                assert!(price(t).is_some(), "{t}");
            }
        }
    }
}
