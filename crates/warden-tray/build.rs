//! Gives warden-tray.exe its icon and the name "AgentWarden" (shown by Windows in
//! notifications, Task Manager and the startup apps list). Uses `windres` from the GNU
//! toolchain; without it (another toolchain) the program is built without them.
use std::path::Path;
use std::process::Command;

#[allow(dead_code)]
#[path = "src/icon.rs"]
mod icon;

/// A .ico file with 32-bit images (BMP entries with an alpha channel).
fn ico(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes.iter().map(|&s| {
        let rgba = icon::draw(icon::Look::Green, s);
        let mask_row = s.div_ceil(32) * 4;
        let mut b = Vec::new();
        for v in [40u32, s, s * 2] {
            b.extend(v.to_le_bytes());
        }
        b.extend(1u16.to_le_bytes());
        b.extend(32u16.to_le_bytes());
        for v in [0u32, s * s * 4 + mask_row * s, 0, 0, 0, 0] {
            b.extend(v.to_le_bytes());
        }
        for y in (0..s).rev() {
            for x in 0..s {
                let p = &rgba[((y * s + x) * 4) as usize..][..4];
                b.extend([p[2], p[1], p[0], p[3]]);
            }
        }
        b.extend(std::iter::repeat_n(0u8, (mask_row * s) as usize));
        b
    }).collect();
    let mut out = Vec::new();
    out.extend([0u16, 1, sizes.len() as u16].iter().flat_map(|v| v.to_le_bytes()));
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (s, img) in sizes.iter().zip(&images) {
        out.extend([*s as u8, *s as u8, 0, 0]); // 256 would be written as 0; not used
        out.extend(1u16.to_le_bytes());
        out.extend(32u16.to_le_bytes());
        out.extend((img.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        out.extend(img);
    }
    out
}

fn main() {
    println!("cargo:rerun-if-changed=src/icon.rs");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") || std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu") {
        return;
    }
    let out = std::env::var("OUT_DIR").unwrap();
    let out = Path::new(&out);
    std::fs::write(out.join("app.ico"), ico(&[16, 20, 24, 32, 40, 48, 64])).unwrap();
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let nums: Vec<&str> = version.split(['.', '-']).take(3).collect();
    let rc = format!(
        "1 ICON \"app.ico\"\n\
         1 VERSIONINFO\nFILEVERSION {v},0\nPRODUCTVERSION {v},0\nBEGIN\n\
         BLOCK \"StringFileInfo\"\nBEGIN\nBLOCK \"040904B0\"\nBEGIN\n\
         VALUE \"FileDescription\", \"AgentWarden\"\nVALUE \"ProductName\", \"AgentWarden\"\n\
         VALUE \"FileVersion\", \"{version}\"\nVALUE \"ProductVersion\", \"{version}\"\n\
         VALUE \"OriginalFilename\", \"warden-tray.exe\"\nEND\nEND\n\
         BLOCK \"VarFileInfo\"\nBEGIN\nVALUE \"Translation\", 0x409, 1200\nEND\nEND\n",
        v = nums.join(",")
    );
    std::fs::write(out.join("app.rc"), rc).unwrap();
    // Relative file names, run in OUT_DIR: windres passes its paths to the preprocessor,
    // which does not cope with spaces in them.
    let windres = std::env::var("WINDRES").unwrap_or_else(|_| "windres".into());
    match Command::new(&windres).current_dir(out).args(["app.rc", "-O", "coff", "-o", "app.res.o"]).status() {
        Ok(s) if s.success() => println!("cargo:rustc-link-arg-bins={}", out.join("app.res.o").display()),
        _ => println!("cargo:warning=windres was not found or failed: warden-tray.exe is built without its icon and name"),
    }
}
