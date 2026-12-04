//! PDF branding from the environment: `REPORT_BRAND_NAME`, `REPORT_BRAND_COLOR` (#rrggbb) and
//! `REPORT_LOGO_JPEG` (path to a JPEG file).

#[derive(Debug, Clone)]
pub struct Logo {
    pub jpeg: Vec<u8>,
    pub width: u16,
    pub height: u16,
    pub components: u8,
}

#[derive(Debug, Clone)]
pub struct Brand {
    pub name: String,
    pub accent: (f64, f64, f64),
    pub logo: Option<Logo>,
}

impl Default for Brand {
    fn default() -> Self {
        Brand {
            name: "Kira".into(),
            accent: (0.05, 0.55, 0.85),
            logo: None,
        }
    }
}

pub fn parse_color(raw: &str) -> Option<(f64, f64, f64)> {
    let h = raw.trim().strip_prefix('#')?;
    if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let part = |i: usize| {
        u8::from_str_radix(&h[i..i + 2], 16)
            .ok()
            .map(|v| f64::from(v) / 255.0)
    };
    Some((part(0)?, part(2)?, part(4)?))
}

/// Size and colour channels from the JPEG frame header.
pub fn read_jpeg(jpeg: Vec<u8>) -> Option<Logo> {
    if !jpeg.starts_with(&[0xff, 0xd8]) {
        return None;
    }
    let mut at = 2;
    while at + 9 < jpeg.len() && jpeg[at] == 0xff {
        let marker = jpeg[at + 1];
        let len = usize::from(u16::from_be_bytes([jpeg[at + 2], jpeg[at + 3]]));
        if (0xc0..=0xc2).contains(&marker) {
            let height = u16::from_be_bytes([jpeg[at + 5], jpeg[at + 6]]);
            let width = u16::from_be_bytes([jpeg[at + 7], jpeg[at + 8]]);
            let components = jpeg[at + 9];
            return (width > 0 && height > 0 && matches!(components, 1 | 3)).then_some(Logo {
                jpeg,
                width,
                height,
                components,
            });
        }
        at += 2 + len;
    }
    None
}

pub fn from_env() -> Brand {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let mut b = Brand::default();
    if let Some(name) = env("REPORT_BRAND_NAME") {
        b.name = name.trim().chars().take(60).collect();
    }
    if let Some(c) = env("REPORT_BRAND_COLOR").and_then(|v| parse_color(&v)) {
        b.accent = c;
    }
    if let Some(path) = env("REPORT_LOGO_JPEG") {
        b.logo = std::fs::read(path.trim())
            .ok()
            .filter(|d| d.len() <= 1_000_000)
            .and_then(read_jpeg);
        if b.logo.is_none() {
            tracing::warn!(
                "REPORT_LOGO_JPEG is not a readable baseline/progressive JPEG under 1 MB"
            );
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_and_jpeg_header() {
        assert_eq!(parse_color("#ff0000"), Some((1.0, 0.0, 0.0)));
        assert_eq!(parse_color("red"), None);
        let jpeg = vec![0xff, 0xd8, 0xff, 0xc0, 0, 17, 8, 0, 20, 0, 80, 3, 0, 0];
        let l = read_jpeg(jpeg).expect("header");
        assert_eq!((l.width, l.height, l.components), (80, 20, 3));
        assert!(read_jpeg(b"png".to_vec()).is_none());
    }
}
