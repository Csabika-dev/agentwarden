//! The tray icons, drawn in code. Each state has its own shape and mark, so it can be told
//! apart without seeing colour: a green shield with a tick, a yellow triangle with "!", a red
//! octagon with a cross, a dark red padlock with a keyhole during lockdown, and a grey circle
//! with a power sign when AgentWarden is off.
//! `build.rs` uses the same drawing for the program's own icon.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Green,
    Yellow,
    Red,
    Lockdown,
    Off,
}

type P = (f32, f32);

fn seg_dist(p: P, a: P, b: P) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    let (x, y) = (a.0 + t * dx - p.0, a.1 + t * dy - p.1);
    (x * x + y * y).sqrt()
}

fn dist(a: P, b: P) -> f32 {
    ((a.0 - b.0).powi(2) + (a.1 - b.1).powi(2)).sqrt()
}

/// Distance from `p` to the polygon's edge if `p` is inside it.
fn in_polygon(poly: &[P], p: P) -> Option<f32> {
    let mut inside = false;
    let mut edge = f32::MAX;
    for i in 0..poly.len() {
        let (a, b) = (poly[i], poly[(i + 1) % poly.len()]);
        if (a.1 > p.1) != (b.1 > p.1) && p.0 < a.0 + (p.1 - a.1) / (b.1 - a.1) * (b.0 - a.0) {
            inside = !inside;
        }
        edge = edge.min(seg_dist(p, a, b));
    }
    inside.then_some(edge)
}

const SHIELD: [P; 11] = [(0.5, 0.03), (0.91, 0.17), (0.89, 0.50), (0.81, 0.68), (0.68, 0.84), (0.5, 0.97), (0.32, 0.84), (0.19, 0.68), (0.11, 0.50), (0.09, 0.17), (0.5, 0.03)];
const TRIANGLE: [P; 3] = [(0.5, 0.04), (0.98, 0.93), (0.02, 0.93)];

fn octagon() -> Vec<P> {
    (0..8).map(|k| {
        let a = (22.5 + 45.0 * k as f32).to_radians();
        (0.5 + 0.48 * a.cos(), 0.5 + 0.48 * a.sin())
    }).collect()
}

/// Distance to the edge of the state's shape, if `p` is inside it.
fn in_body(look: Look, p: P) -> Option<f32> {
    match look {
        Look::Green => in_polygon(&SHIELD, p),
        Look::Yellow => in_polygon(&TRIANGLE, p),
        Look::Red => in_polygon(&octagon(), p),
        Look::Lockdown => {
            // A padlock: a body, and a shackle (half a ring) above it.
            let body = (p.0 > 0.12 && p.0 < 0.88 && p.1 > 0.44 && p.1 < 0.97).then(|| (p.0 - 0.12).min(0.88 - p.0).min(p.1 - 0.44).min(0.97 - p.1));
            let ring = 0.085 - (dist(p, (0.5, 0.40)) - 0.25).abs();
            let shackle = (p.1 < 0.46 && ring >= 0.0).then_some(ring);
            match (body, shackle) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            }
        }
        Look::Off => {
            let r = 0.47 - dist(p, (0.5, 0.5));
            (r >= 0.0).then_some(r)
        }
    }
}

fn in_mark(look: Look, p: P) -> bool {
    let w = 0.065; // half the stroke width
    match look {
        Look::Green => seg_dist(p, (0.29, 0.50), (0.45, 0.66)) < w || seg_dist(p, (0.45, 0.66), (0.73, 0.35)) < w,
        Look::Yellow => seg_dist(p, (0.5, 0.36), (0.5, 0.62)) < w || dist(p, (0.5, 0.78)) < 0.075,
        Look::Red => seg_dist(p, (0.33, 0.33), (0.67, 0.67)) < w || seg_dist(p, (0.67, 0.33), (0.33, 0.67)) < w,
        Look::Lockdown => dist(p, (0.5, 0.63)) < 0.105 || seg_dist(p, (0.5, 0.65), (0.5, 0.85)) < w,
        Look::Off => {
            let c = (0.5, 0.54);
            let ring = (dist(p, c) - 0.22).abs() < w * 0.85;
            // The ring is open at the top, where the bar is.
            let gap = p.1 < c.1 && (p.0 - c.0).abs() < (c.1 - p.1) * 0.75;
            (ring && !gap) || seg_dist(p, (0.5, 0.21), (0.5, 0.50)) < w * 0.85
        }
    }
}

fn colours(look: Look) -> ([f32; 3], [f32; 3]) {
    let white = [255.0, 255.0, 255.0];
    match look {
        Look::Green => ([30.0, 142.0, 62.0], white),
        Look::Yellow => ([249.0, 171.0, 0.0], [32.0, 32.0, 32.0]), // dark mark: white on yellow is hard to read
        Look::Red => ([217.0, 48.0, 37.0], white),
        Look::Lockdown => ([165.0, 29.0, 29.0], white),
        Look::Off => ([110.0, 116.0, 122.0], white),
    }
}

/// The icon as RGBA pixels (not premultiplied), `size * size * 4` bytes, top row first.
pub fn draw(look: Look, size: u32) -> Vec<u8> {
    const N: u32 = 4; // samples per pixel in each direction, for smooth edges
    let (fill, mark) = colours(look);
    let border = fill.map(|c| c * 0.55);
    let px = 1.0 / size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (mut rgb, mut alpha) = ([0.0f32; 3], 0.0f32);
            for sy in 0..N {
                for sx in 0..N {
                    let p = ((x as f32 + (sx as f32 + 0.5) / N as f32) * px, (y as f32 + (sy as f32 + 0.5) / N as f32) * px);
                    let Some(edge) = in_body(look, p) else { continue };
                    // A one-pixel darker outline keeps the shape visible on light and dark taskbars.
                    let c = if in_mark(look, p) { mark } else if edge < px { border } else { fill };
                    for i in 0..3 {
                        rgb[i] += c[i];
                    }
                    alpha += 1.0;
                }
            }
            if alpha == 0.0 {
                out.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                out.extend(rgb.iter().map(|c| (c / alpha).round() as u8));
                out.push((alpha / (N * N) as f32 * 255.0).round() as u8);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Look; 5] = [Look::Green, Look::Yellow, Look::Red, Look::Lockdown, Look::Off];

    /// What the icon looks like without colour: each pixel is clear, dark or light.
    fn grey(look: Look, size: u32) -> Vec<u8> {
        draw(look, size).chunks(4).map(|p| {
            let luma = 0.299 * p[0] as f32 + 0.587 * p[1] as f32 + 0.114 * p[2] as f32;
            if p[3] < 128 { 0 } else if luma < 128.0 { 1 } else { 2 }
        }).collect()
    }

    #[test]
    fn every_state_has_its_own_shape_and_mark_even_without_colour() {
        for size in [16, 20, 24, 32] {
            for (i, a) in ALL.iter().enumerate() {
                for b in &ALL[i + 1..] {
                    let differ = grey(*a, size).iter().zip(grey(*b, size)).filter(|(x, y)| **x != *y).count();
                    assert!(differ >= (size * size / 20) as usize, "{a:?} and {b:?} look alike at {size} px ({differ} pixels differ)");
                }
            }
        }
    }

    #[test]
    fn every_state_has_a_visible_mark_inside_its_shape() {
        for look in ALL {
            let (fill, mark) = colours(look);
            let px = draw(look, 32);
            let near = |c: [f32; 3], p: &[u8]| (0..3).all(|i| (p[i] as f32 - c[i]).abs() < 8.0) && p[3] == 255;
            let marks = px.chunks(4).filter(|p| near(mark, p)).count();
            let body = px.chunks(4).filter(|p| near(fill, p)).count();
            assert!(marks > 40 && body > 150, "{look:?}: {marks} mark pixels, {body} body pixels");
        }
    }

    #[test]
    fn corners_are_transparent() {
        for look in ALL {
            let px = draw(look, 16);
            for i in [0, 15, 16 * 15, 16 * 16 - 1] {
                assert_eq!(px[i * 4 + 3], 0, "{look:?} pixel {i}");
            }
        }
    }
}
