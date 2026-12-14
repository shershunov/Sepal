use slint::Color;

use slint::ComponentHandle as _;

use crate::{AppWindow, Palette, Theme};

#[derive(Debug)]
pub(crate) struct Scheme {
    pub(crate) id: &'static str,
    /// The display name in the settings.
    pub(crate) name: &'static str,
    surface: [u32; 6],
    text: [u32; 4],
    accent: u32,
    on_accent: u32,
    healthy: u32,
    warning: u32,
    danger: u32,
}

/// The colors as arrays. `scheme` maps each position to a role color.
struct Values {
    surface: [u32; 6],
    text: [u32; 4],
    /// The accent, the text on the accent, healthy, warning, danger and info. Sepal does not use
    /// the info color.
    roles: [u32; 6],
}

const fn scheme(id: &'static str, name: &'static str, values: Values) -> Scheme {
    let [accent, on_accent, healthy, warning, danger, _info] = values.roles;
    Scheme {
        id,
        name,
        surface: values.surface,
        text: values.text,
        accent,
        on_accent,
        healthy,
        warning,
        danger,
    }
}

/// The schemes in the order of the settings. Each scheme is dark and has one accent color.
pub(crate) const SCHEMES: [Scheme; 5] = [
    scheme(
        "basalt",
        "Basalt",
        Values {
            surface: [
                0x16_1618, 0x1e_1d20, 0x25_2428, 0x2d_2c30, 0x36_3439, 0x43_4147,
            ],
            text: [0xee_eef0, 0xc8_c6ce, 0x9f_9da6, 0x6f_6d78],
            roles: [
                0x9d_92f5, 0x12_0e21, 0x5f_ca8f, 0xe6_b450, 0xf0_736e, 0x6c_b6ff,
            ],
        },
    ),
    scheme(
        "graphite",
        "Graphite",
        Values {
            surface: [
                0x0a_0b0d, 0x11_1214, 0x17_191b, 0x1e_2023, 0x27_282b, 0x33_3539,
            ],
            text: [0xf7_f8f8, 0xd0_d6e0, 0x8a_8f98, 0x62_666d],
            roles: [
                0x52_b6f2, 0x07_1019, 0x55_c794, 0xe5_b84f, 0xf2_706b, 0x8e_9bf0,
            ],
        },
    ),
    scheme(
        "slate",
        "Slate",
        Values {
            surface: [
                0x1e_2126, 0x25_292e, 0x2d_3036, 0x34_383e, 0x3e_4248, 0x4b_5056,
            ],
            text: [0xdc_e0e5, 0xb7_bdc8, 0xa0_a7b1, 0x75_7b84],
            roles: [
                0x6a_a9f7, 0x0b_1420, 0x6b_c46d, 0xda_aa3f, 0xf4_7067, 0x76_bcc8,
            ],
        },
    ),
    scheme(
        "stone",
        "Stone",
        Values {
            surface: [
                0x12_110f, 0x1a_1917, 0x22_211e, 0x2b_2926, 0x33_312e, 0x40_3e3a,
            ],
            text: [0xf0_efed, 0xc9_c7c2, 0x9a_9893, 0x6b_6964],
            roles: [
                0x4e_a7fc, 0x06_111f, 0x6c_c08a, 0xdf_b04e, 0xf0_716b, 0x6f_bfcc,
            ],
        },
    ),
    scheme(
        "ash",
        "Ash",
        Values {
            surface: [
                0x26_2422, 0x2e_2c29, 0x36_3431, 0x3e_3c39, 0x48_4541, 0x56_524e,
            ],
            text: [0xed_ebe7, 0xcf_ccc6, 0xaf_aca6, 0x83_807a],
            roles: [
                0x8f_a5f7, 0x0b_1124, 0x8c_cb92, 0xe3_b860, 0xf5_8a82, 0x75_c7f0,
            ],
        },
    ),
];

/// The ID of the default scheme: the first scheme of `SCHEMES`.
pub(crate) const DEFAULT_SCHEME: &str = "basalt";

/// An unknown ID gives the default scheme.
pub(crate) fn find_scheme(id: &str) -> &'static Scheme {
    SCHEMES
        .iter()
        .find(|scheme| scheme.id == id)
        .unwrap_or(&SCHEMES[0])
}

/// A color with straight alpha. Each channel is from 0 to 1.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Rgba {
    pub(crate) r: f32,
    pub(crate) g: f32,
    pub(crate) b: f32,
    pub(crate) a: f32,
}

pub(crate) fn hex(value: u32) -> Rgba {
    let channel =
        |shift: u32| f32::from(u8::try_from((value >> shift) & 0xff).unwrap_or(0)) / 255.0;
    Rgba {
        r: channel(16),
        g: channel(8),
        b: channel(0),
        a: 1.0,
    }
}

const TRANSPARENT: Rgba = Rgba {
    r: 0.0,
    g: 0.0,
    b: 0.0,
    a: 0.0,
};

const WHITE: Rgba = Rgba {
    r: 1.0,
    g: 1.0,
    b: 1.0,
    a: 1.0,
};

/// CSS `color-mix(in srgb, first share, second)`: an interpolation of premultiplied channels.
/// `share` is from 0 to 1.
pub(crate) fn mix(first: Rgba, second: Rgba, share: f32) -> Rgba {
    let alpha = first.a * share + second.a * (1.0 - share);
    if alpha <= 0.0 {
        return TRANSPARENT;
    }
    let channel = |x: f32, y: f32| (x * first.a * share + y * second.a * (1.0 - share)) / alpha;
    Rgba {
        r: channel(first.r, second.r),
        g: channel(first.g, second.g),
        b: channel(first.b, second.b),
        a: alpha,
    }
}

/// CSS `color-mix(in srgb, color share, transparent)`.
pub(crate) fn alpha(color: Rgba, share: f32) -> Rgba {
    mix(color, TRANSPARENT, share)
}

pub(crate) fn to_color(color: Rgba) -> Color {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the clamp and the factor 255 keep the value in the range of u8"
    )]
    let byte = |value: f32| (value.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color::from_argb_u8(byte(color.a), byte(color.r), byte(color.g), byte(color.b))
}

/// The sample colors in the settings: the work area, the accent and the text.
pub(crate) fn sample(scheme: &Scheme) -> [Color; 3] {
    [
        to_color(hex(scheme.surface[1])),
        to_color(hex(scheme.accent)),
        to_color(hex(scheme.text[0])),
    ]
}

/// An unknown ID gives the default scheme.
pub(crate) fn apply(app: &AppWindow, scheme: &str) {
    app.global::<Theme>().set_p(palette(find_scheme(scheme)));
}

pub(crate) fn palette(scheme: &Scheme) -> Palette {
    let surface = scheme.surface.map(hex);
    let text = scheme.text.map(hex);
    let accent = hex(scheme.accent);
    let healthy = hex(scheme.healthy);
    let warning = hex(scheme.warning);
    let danger = hex(scheme.danger);
    let tone = |share: f32| alpha(text[0], share);
    let color = to_color;
    Palette {
        chrome_bg: color(surface[0]),
        bg_root: color(surface[1]),
        bg_surface: color(surface[2]),
        bg_surface_alt: color(surface[3]),
        bg_input: color(surface[3]),
        bg_popup: color(surface[2]),
        bg_elevated: color(surface[4]),
        bg_raised: color(surface[5]),
        bg_key: color(surface[4]),
        bg_hover: color(tone(0.05)),
        text_primary: color(text[0]),
        text_secondary: color(text[1]),
        text_muted: color(text[2]),
        text_tertiary: color(text[3]),
        text_on_accent: color(hex(scheme.on_accent)),
        accent: color(accent),
        accent_hi: color(mix(accent, WHITE, 0.86)),
        accent_muted: color(alpha(accent, 0.16)),
        accent_ghost: color(alpha(accent, 0.08)),
        healthy: color(healthy),
        healthy_bg: color(alpha(healthy, 0.14)),
        healthy_ink: color(mix(healthy, text[0], 0.5)),
        warning: color(warning),
        warning_bg: color(alpha(warning, 0.14)),
        warning_ink: color(mix(warning, text[0], 0.5)),
        danger: color(danger),
        danger_bg: color(alpha(danger, 0.14)),
        danger_ink: color(mix(danger, text[0], 0.5)),
        scrollbar_thumb: color(tone(0.09)),
        scrollbar_thumb_hover: color(tone(0.18)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The relative luminance of WCAG 2.2.
    fn luminance(color: Color) -> f32 {
        let linear = |value: u8| {
            let value = f32::from(value) / 255.0;
            if value <= 0.040_45 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(color.red())
            + 0.7152 * linear(color.green())
            + 0.0722 * linear(color.blue())
    }

    fn contrast(first: Color, second: Color) -> f32 {
        let (a, b) = (luminance(first), luminance(second));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn an_unknown_scheme_gives_the_default_scheme() {
        assert_eq!(find_scheme("rose").id, DEFAULT_SCHEME);
        assert_eq!(find_scheme(DEFAULT_SCHEME).id, DEFAULT_SCHEME);
    }

    #[test]
    fn mix_matches_color_mix_of_css() {
        let accent = alpha(hex(0xc4_a7e7), 0.16);
        assert_eq!(to_color(accent).red(), 0xc4);
        assert_eq!(to_color(accent).alpha(), 41);
        let ink = to_color(mix(hex(0x8f_d0a4), hex(0xe0_def4), 0.5));
        assert_eq!((ink.red(), ink.green(), ink.blue()), (0xb8, 0xd7, 0xcc));
    }

    #[test]
    fn informative_text_has_a_contrast_of_4_5_on_each_surface() {
        for scheme in &SCHEMES {
            let palette = palette(scheme);
            for surface in [
                palette.chrome_bg,
                palette.bg_root,
                palette.bg_surface,
                palette.bg_surface_alt,
            ] {
                for text in [
                    palette.text_primary,
                    palette.text_secondary,
                    palette.text_muted,
                ] {
                    let ratio = contrast(text, surface);
                    assert!(ratio >= 4.5, "scheme {}: contrast {ratio}", scheme.id);
                }
            }
            assert!(
                contrast(palette.text_on_accent, palette.accent) >= 4.5,
                "scheme {}",
                scheme.id
            );
        }
    }
}
