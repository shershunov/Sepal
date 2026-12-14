use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

/// The distance between two dots in logical pixels.
const PITCH: f32 = 28.0;
const RADIUS: f32 = 1.5;
/// The opacity of a dot near the card. Far from the card, a dot keeps 45 % of it.
const BASE: f32 = 0.17;
/// A lit dot covers this share of the remaining opacity.
const LIT: f32 = 0.42;
/// About this share of the dots are lit.
const LIT_SHARE: f64 = 0.13;
/// The largest side of the picture in physical pixels. A larger window stretches the picture.
const MAX_SIDE: f32 = 8192.0;

/// The dot grid behind the unlock screens: white dots on a transparent picture. The sizes are in
/// logical pixels. `scale` gives the physical pixels in a logical pixel. The grid has a dot at
/// the center height and half a step beside the center.
pub(crate) fn render(width: f32, height: f32, center_x: f32, center_y: f32, scale: f32) -> Image {
    Image::from_rgba8_premultiplied(draw(width, height, center_x, center_y, scale))
}

fn draw(
    width: f32,
    height: f32,
    center_x: f32,
    center_y: f32,
    scale: f32,
) -> SharedPixelBuffer<Rgba8Pixel> {
    let scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let side = |logical: f32| {
        let physical = (logical * scale).round();
        if physical.is_finite() {
            physical.clamp(1.0, MAX_SIDE) as u32
        } else {
            1
        }
    };
    let (columns, rows) = (side(width), side(height));
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(columns, rows);
    let canvas = Canvas {
        columns: columns as usize,
        rows: rows as usize,
    };
    let pixels = buffer.make_mut_slice();
    let start_x = (center_x - PITCH / 2.0).rem_euclid(PITCH);
    let start_y = center_y.rem_euclid(PITCH);
    let limit_x = columns as f32 / scale + PITCH;
    let limit_y = rows as f32 / scale + PITCH;
    let mut column = 0_u32;
    while start_x + column as f32 * PITCH < limit_x {
        let x = start_x + column as f32 * PITCH;
        let mut row = 0_u32;
        while start_y + row as f32 * PITCH < limit_y {
            let y = start_y + row as f32 * PITCH;
            let distance = (x - center_x).hypot(y - center_y);
            let mut alpha = BASE * (1.0 - 0.55 * smoothstep(260.0, 620.0, distance));
            if noise(column, row) < LIT_SHARE {
                alpha += LIT * (1.0 - alpha);
            }
            canvas.dot(pixels, x * scale, y * scale, RADIUS * scale, alpha);
            row += 1;
        }
        column += 1;
    }
    buffer
}

struct Canvas {
    columns: usize,
    rows: usize,
}

impl Canvas {
    /// Draws a round dot with a soft edge of one pixel. The dots of the grid do not overlap.
    fn dot(&self, pixels: &mut [Rgba8Pixel], x: f32, y: f32, radius: f32, alpha: f32) {
        let first = |center: f32| (center - radius - 1.0).floor().max(0.0) as usize;
        let last = |center: f32, count: usize| {
            ((center + radius + 1.0).ceil().max(0.0) as usize).min(count)
        };
        for py in first(y)..last(y, self.rows) {
            for px in first(x)..last(x, self.columns) {
                let distance = (px as f32 + 0.5 - x).hypot(py as f32 + 0.5 - y);
                let cover = (radius + 0.5 - distance).clamp(0.0, 1.0);
                if cover <= 0.0 {
                    continue;
                }
                let value = (cover * alpha * 255.0).round() as u8;
                if let Some(pixel) = pixels.get_mut(py * self.columns + px) {
                    *pixel = Rgba8Pixel::new(value, value, value, value);
                }
            }
        }
    }
}

fn smoothstep(low: f32, high: f32, value: f32) -> f32 {
    let t = ((value - low) / (high - low)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Returns a value in the range `0.0..1.0` for a dot. The values look random. A dot always gets
/// the same value.
fn noise(column: u32, row: u32) -> f64 {
    let value =
        (f64::from(column) * 127.1 + f64::from(row) * 311.7 + 11.0 * 74.7).sin() * 43_758.545_3;
    value - value.floor()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alpha_at(buffer: &SharedPixelBuffer<Rgba8Pixel>, x: usize, y: usize) -> u8 {
        let index = y * buffer.width() as usize + x;
        buffer.as_slice().get(index).map_or(0, |pixel| pixel.a)
    }

    #[test]
    fn picture_has_physical_size() {
        let buffer = draw(100.0, 50.0, 50.0, 25.0, 1.5);
        assert_eq!((buffer.width(), buffer.height()), (150, 75));
    }

    #[test]
    fn dot_sits_on_the_grid_and_gap_stays_clear() {
        let buffer = draw(200.0, 200.0, 114.0, 100.0, 1.0);
        assert!(alpha_at(&buffer, 100, 100) > 0);
        assert_eq!(alpha_at(&buffer, 114, 100), 0);
    }

    #[test]
    fn some_dots_are_lit() {
        let lit = (0..40)
            .flat_map(|column| (0..40).map(move |row| (column, row)))
            .filter(|&(column, row)| noise(column, row) < LIT_SHARE)
            .count();
        assert!((100..=320).contains(&lit), "{lit} of 1600 dots are lit");
    }

    #[test]
    fn bad_input_gives_a_small_picture() {
        let buffer = draw(f32::NAN, -5.0, 0.0, 0.0, 0.0);
        assert_eq!((buffer.width(), buffer.height()), (1, 1));
    }
}
