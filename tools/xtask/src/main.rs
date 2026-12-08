//! Build helper.
//!
//!   cargo run -p xtask -- icon            # render assets/icon-*.png and app.ico
//!   cargo run -p xtask -- stamp <exe>     # embed icon + version info into an .exe
//!   cargo run -p xtask -- ipc '<json>'    # send one request body to the service pipe (testing)
//!
//! The GNU Rust toolchain ships no resource compiler, so `stamp` writes the
//! RT_ICON / RT_GROUP_ICON / RT_VERSION resources with the Win32
//! BeginUpdateResource API instead.

use std::path::{Path, PathBuf};

use tiny_skia::{
    Color, FillRule, GradientStop, LineCap, LineJoin, LinearGradient, Paint, PathBuilder, Pixmap, Point, SpreadMode,
    Stroke, Transform,
};

const SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("icon") => icon(),
        Some("stamp") => {
            let exe = args.get(1).expect("usage: stamp <exe> [description]");
            let desc = args.get(2).map(String::as_str).unwrap_or("TunSplit");
            stamp(Path::new(exe), desc);
        }
        Some("ipc") => ipc(args.get(1).expect("usage: ipc '<request body json>'")),
        _ => {
            eprintln!("usage: xtask icon | xtask stamp <exe> [description] | xtask ipc '<json>'");
            std::process::exit(2);
        }
    }
}

// ---------------------------------------------------------------- icon ----

fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::from_rgba8(r, g, b, 255)
}

// TunSplit brand colours (keep in step with src/multivpn-desktop/src/theme.rs).
const INK: (u8, u8, u8) = (0x0B, 0x15, 0x30);
const NAVY: (u8, u8, u8) = (0x15, 0x3E, 0x6E);
const TEAL: (u8, u8, u8) = (0x2D, 0xD4, 0xBF);
const AMBER: (u8, u8, u8) = (0xFB, 0xBF, 0x24);
const MIST: (u8, u8, u8) = (0xE8, 0xF0, 0xF8);

fn c((r, g, b): (u8, u8, u8)) -> Color {
    rgb(r, g, b)
}

fn solid(col: Color) -> Paint<'static> {
    let mut p = Paint::default();
    p.anti_alias = true;
    p.set_color(col);
    p
}

fn gradient(from: Point, to: Point, a: Color, b: Color) -> Paint<'static> {
    let mut p = Paint::default();
    p.anti_alias = true;
    p.shader = LinearGradient::new(from, to, vec![GradientStop::new(0.0, a), GradientStop::new(1.0, b)], SpreadMode::Pad, Transform::identity()).unwrap();
    p
}

fn rounded_rect(x0: f32, y0: f32, x1: f32, y1: f32, r: f32) -> tiny_skia::Path {
    let mut pb = PathBuilder::new();
    pb.move_to(x0 + r, y0);
    pb.line_to(x1 - r, y0);
    pb.quad_to(x1, y0, x1, y0 + r);
    pb.line_to(x1, y1 - r);
    pb.quad_to(x1, y1, x1 - r, y1);
    pb.line_to(x0 + r, y1);
    pb.quad_to(x0, y1, x0, y1 - r);
    pb.line_to(x0, y0 + r);
    pb.quad_to(x0, y0, x0 + r, y0);
    pb.close();
    pb.finish().unwrap()
}

/// The TunSplit mark in a 256x256 design space, drawn with transform `t`:
/// a tunnel portal; one path enters it from below and splits into two
/// lanes (teal and amber), one per VPN. `tile` adds the dark rounded tile.
/// Small sizes use heavier strokes and drop the lane end dots.
fn draw_mark(pm: &mut Pixmap, t: Transform, small: bool, tile: bool) {
    if tile {
        let tile = rounded_rect(8.0, 8.0, 248.0, 248.0, 56.0);
        pm.fill_path(&tile, &gradient(Point::from_xy(40.0, 8.0), Point::from_xy(216.0, 248.0), c(INK), c(NAVY)), FillRule::Winding, t, None);
    }

    // Tunnel portal: an arch standing on the ground line.
    let k = 0.5523 * 74.0;
    let mut arch = PathBuilder::new();
    arch.move_to(54.0, 204.0);
    arch.line_to(54.0, 130.0);
    arch.cubic_to(54.0, 130.0 - k, 128.0 - k, 56.0, 128.0, 56.0);
    arch.cubic_to(128.0 + k, 56.0, 202.0, 130.0 - k, 202.0, 130.0);
    arch.line_to(202.0, 204.0);
    let arch = arch.finish().unwrap();
    let round = |w: f32| Stroke { width: w, line_cap: LineCap::Round, line_join: LineJoin::Round, ..Stroke::default() };
    pm.stroke_path(&arch, &solid(c(MIST)), &round(if small { 28.0 } else { 20.0 }), t, None);

    // Lanes: trunk from outside the tunnel to the fork, then two branches.
    let lane = round(if small { 24.0 } else { 16.0 });
    let fork = (128.0, 166.0);
    for (ex, col) in [(98.0, c(TEAL)), (158.0, c(AMBER))] {
        let ey = if small { 112.0 } else { 118.0 };
        let mut b = PathBuilder::new();
        b.move_to(fork.0, fork.1);
        b.cubic_to(fork.0, fork.1 - 24.0, ex, ey + 30.0, ex, ey);
        pm.stroke_path(&b.finish().unwrap(), &solid(col), &lane, t, None);
        if !small {
            pm.fill_path(&PathBuilder::from_circle(ex, ey - 2.0, 11.5).unwrap(), &solid(col), FillRule::Winding, t, None);
        }
    }
    let mut trunk = PathBuilder::new();
    trunk.move_to(128.0, if small { 226.0 } else { 222.0 });
    trunk.line_to(fork.0, fork.1);
    pm.stroke_path(&trunk.finish().unwrap(), &solid(c(MIST)), &lane, t, None);
}

fn render(size: u32) -> Pixmap {
    let mut pm = Pixmap::new(size, size).expect("size");
    let s = size as f32 / 256.0;
    draw_mark(&mut pm, Transform::from_scale(s, s), size <= 24, true);
    pm
}

// ---------------------------------------------------------- installer ----

fn load_font(file: &str) -> ab_glyph::FontVec {
    let dir = std::env::var_os("WINDIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows")).join("Fonts");
    let bytes = std::fs::read(dir.join(file)).unwrap_or_else(|e| panic!("font {file}: {e}"));
    ab_glyph::FontVec::try_from_vec(bytes).expect("font")
}

fn text_width(font: &ab_glyph::FontVec, px: f32, text: &str) -> f32 {
    use ab_glyph::{Font, ScaleFont};
    let sf = font.as_scaled(px);
    let mut w = 0.0;
    let mut prev = None;
    for ch in text.chars() {
        let id = sf.glyph_id(ch);
        if let Some(p) = prev {
            w += sf.kern(p, id);
        }
        w += sf.h_advance(id);
        prev = Some(id);
    }
    w
}

/// Draw `text` with its baseline at `y`, blending onto the pixmap.
fn draw_text(pm: &mut Pixmap, font: &ab_glyph::FontVec, px: f32, x: f32, y: f32, (r, g, b): (u8, u8, u8), text: &str) {
    use ab_glyph::{Font, ScaleFont};
    let sf = font.as_scaled(px);
    let (w, h) = (pm.width() as i32, pm.height() as i32);
    let mut pen = x;
    let mut prev = None;
    for ch in text.chars() {
        let id = sf.glyph_id(ch);
        if let Some(p) = prev {
            pen += sf.kern(p, id);
        }
        let glyph = id.with_scale_and_position(px, ab_glyph::point(pen, y));
        pen += sf.h_advance(id);
        prev = Some(id);
        let Some(outline) = font.outline_glyph(glyph) else { continue };
        let bounds = outline.px_bounds();
        let data = pm.data_mut();
        outline.draw(|gx, gy, cov| {
            let (px_, py_) = (bounds.min.x as i32 + gx as i32, bounds.min.y as i32 + gy as i32);
            if px_ < 0 || py_ < 0 || px_ >= w || py_ >= h {
                return;
            }
            let i = ((py_ * w + px_) * 4) as usize;
            let a = cov.clamp(0.0, 1.0);
            // Destination is opaque (premultiplied == straight here).
            for (j, src) in [r, g, b].into_iter().enumerate() {
                data[i + j] = (src as f32 * a + data[i + j] as f32 * (1.0 - a)).round() as u8;
            }
        });
    }
}

/// 24-bit bottom-up BMP, as WiX expects for its dialog bitmaps.
fn save_bmp(pm: &Pixmap, path: &Path) {
    let (w, h) = (pm.width(), pm.height());
    let row = (w * 3).div_ceil(4) * 4;
    let size = 54 + row * h;
    let mut b = Vec::with_capacity(size as usize);
    b.extend_from_slice(b"BM");
    for v in [size, 0, 54, 40] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&(w as i32).to_le_bytes());
    b.extend_from_slice(&(h as i32).to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&24u16.to_le_bytes());
    for v in [0u32, row * h, 2835, 2835, 0, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    let px = pm.data();
    for y in (0..h).rev() {
        let start = b.len();
        for x in 0..w {
            let i = ((y * w + x) * 4) as usize;
            b.extend_from_slice(&[px[i + 2], px[i + 1], px[i]]);
        }
        while (b.len() - start) % 4 != 0 {
            b.push(0);
        }
    }
    std::fs::write(path, b).unwrap();
}

/// WiX "dialog" bitmap (493x312, Welcome and Finish pages): a brand panel on
/// the left 164 px; WiX draws its own text on the white area to the right.
fn installer_dialog() -> Pixmap {
    let mut pm = Pixmap::new(493, 312).unwrap();
    pm.fill(Color::WHITE);
    let panel = tiny_skia::Rect::from_xywh(0.0, 0.0, 164.0, 312.0).unwrap();
    pm.fill_rect(panel, &gradient(Point::from_xy(0.0, 0.0), Point::from_xy(164.0, 312.0), c(INK), c(NAVY)), Transform::identity(), None);

    // Faint lanes sweeping across the bottom of the panel, clipped to it.
    let mut clip = tiny_skia::Mask::new(493, 312).unwrap();
    clip.fill_path(&PathBuilder::from_rect(panel), FillRule::Winding, false, Transform::identity());
    for (dx, col, alpha) in [(0.0, TEAL, 90u8), (26.0, AMBER, 80u8)] {
        let mut p = PathBuilder::new();
        p.move_to(-10.0, 300.0 - dx * 0.4);
        p.cubic_to(50.0, 292.0 - dx, 100.0, 250.0 - dx, 180.0, 236.0 - dx);
        let paint = solid(Color::from_rgba8(col.0, col.1, col.2, alpha));
        pm.stroke_path(&p.finish().unwrap(), &paint, &Stroke { width: 3.0, line_cap: LineCap::Round, ..Stroke::default() }, Transform::identity(), Some(&clip));
    }

    // The mark, without its tile (the panel is the tile), then the name.
    let s = 92.0 / 256.0;
    draw_mark(&mut pm, Transform::from_row(s, 0.0, 0.0, s, 82.0 - 46.0, 52.0), false, false);
    let bold = load_font("segoeuib.ttf");
    let regular = load_font("segoeui.ttf");
    let name = "TunSplit";
    let w = text_width(&bold, 28.0, name);
    draw_text(&mut pm, &bold, 28.0, 82.0 - w / 2.0, 186.0, MIST, name);
    let tag = "Split-tunnel VPN";
    let w = text_width(&regular, 12.5, tag);
    draw_text(&mut pm, &regular, 12.5, 82.0 - w / 2.0, 206.0, TEAL, tag);
    pm
}

/// WiX "banner" bitmap (493x58, top of the inner pages). WiX draws the
/// page title in black at the top left, so the left stays white; the mark
/// sits on the right above a teal-to-amber accent line.
fn installer_banner() -> Pixmap {
    let mut pm = Pixmap::new(493, 58).unwrap();
    pm.fill(Color::WHITE);
    let fade = tiny_skia::Rect::from_xywh(300.0, 0.0, 193.0, 55.0).unwrap();
    pm.fill_rect(fade, &gradient(Point::from_xy(300.0, 0.0), Point::from_xy(493.0, 0.0), Color::WHITE, rgb(0xEA, 0xF6, 0xF6)), Transform::identity(), None);
    let s = 42.0 / 256.0;
    draw_mark(&mut pm, Transform::from_row(s, 0.0, 0.0, s, 440.0, 6.0), false, true);
    let line = tiny_skia::Rect::from_xywh(0.0, 55.0, 493.0, 3.0).unwrap();
    pm.fill_rect(line, &gradient(Point::from_xy(0.0, 0.0), Point::from_xy(493.0, 0.0), c(TEAL), c(AMBER)), Transform::identity(), None);
    pm
}

fn icon() {
    let assets = root().join("src").join("multivpn-desktop").join("assets");
    std::fs::create_dir_all(&assets).unwrap();
    let mut dir = ico::IconDir::new(ico::ResourceType::Icon);
    for size in SIZES {
        let pm = render(size);
        pm.save_png(assets.join(format!("icon-{size}.png"))).unwrap();
        let mut rgba = Vec::with_capacity((size * size * 4) as usize);
        for px in pm.pixels() {
            let c = px.demultiply();
            rgba.extend_from_slice(&[c.red(), c.green(), c.blue(), c.alpha()]);
        }
        let img = ico::IconImage::from_rgba_data(size, size, rgba);
        dir.add_entry(ico::IconDirEntry::encode(&img).unwrap());
    }
    let ico_path = assets.join("app.ico");
    dir.write(std::fs::File::create(&ico_path).unwrap()).unwrap();
    println!("wrote {} and icon-*.png", ico_path.display());

    // Installer artwork (BMP for WiX, PNG copies for review).
    for (name, pm) in [("installer-dialog", installer_dialog()), ("installer-banner", installer_banner())] {
        save_bmp(&pm, &assets.join(format!("{name}.bmp")));
        pm.save_png(assets.join(format!("{name}.png"))).unwrap();
    }
    println!("wrote installer-dialog.bmp and installer-banner.bmp");
}

// --------------------------------------------------------------- stamp ----

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn pad4(b: &mut Vec<u8>) {
    while b.len() % 4 != 0 {
        b.push(0);
    }
}

/// One node of a VS_VERSIONINFO tree.
fn ver_node(key: &str, typ: u16, value: &[u8], value_len: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; 6];
    b.extend(utf16z(key));
    pad4(&mut b);
    b.extend_from_slice(value);
    for c in children {
        pad4(&mut b);
        b.extend_from_slice(c);
    }
    let len = b.len() as u16;
    b[0..2].copy_from_slice(&len.to_le_bytes());
    b[2..4].copy_from_slice(&value_len.to_le_bytes());
    b[4..6].copy_from_slice(&typ.to_le_bytes());
    b
}

fn version_resource(desc: &str, file_name: &str) -> Vec<u8> {
    let v: Vec<u32> = env!("CARGO_PKG_VERSION").split('.').map(|x| x.parse().unwrap_or(0)).collect();
    let (ma, mi, pa) = (v[0], v[1], v[2]);
    let ms = (ma << 16) | mi;
    let ls = pa << 16;
    let mut fixed = Vec::new();
    for x in [0xFEEF04BDu32, 0x0001_0000, ms, ls, ms, ls, 0x3F, 0, 0x0004_0004, 1, 0, 0, 0] {
        fixed.extend_from_slice(&x.to_le_bytes());
    }
    let ver = format!("{ma}.{mi}.{pa}.0");
    let strings: Vec<Vec<u8>> = [
        ("CompanyName", "TunSplit project"),
        ("FileDescription", desc),
        ("FileVersion", ver.as_str()),
        ("InternalName", file_name),
        ("LegalCopyright", "GPL-3.0-or-later"),
        ("OriginalFilename", file_name),
        ("ProductName", "TunSplit"),
        ("ProductVersion", ver.as_str()),
    ]
    .iter()
    .map(|(k, val)| ver_node(k, 1, &utf16z(val), (val.encode_utf16().count() + 1) as u16, &[]))
    .collect();
    let table = ver_node("040904B0", 1, &[], 0, &strings);
    let sfi = ver_node("StringFileInfo", 1, &[], 0, &[table]);
    let translation: Vec<u8> = [0x0409u16, 0x04B0].iter().flat_map(|x| x.to_le_bytes()).collect();
    let var = ver_node("Translation", 0, &translation, 4, &[]);
    let vfi = ver_node("VarFileInfo", 1, &[], 0, &[var]);
    ver_node("VS_VERSION_INFO", 0, &fixed, fixed.len() as u16, &[sfi, vfi])
}

fn stamp(exe: &Path, desc: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::BOOL;
    use windows::Win32::System::LibraryLoader::{BeginUpdateResourceW, EndUpdateResourceW, UpdateResourceW};

    let ico = std::fs::read(root().join("src").join("multivpn-desktop").join("assets").join("app.ico"))
        .expect("run `xtask icon` first");
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    let mut group = vec![0u8, 0, 1, 0];
    group.extend_from_slice(&(count as u16).to_le_bytes());
    let mut images = Vec::new();
    for i in 0..count {
        let e = &ico[6 + i * 16..6 + (i + 1) * 16];
        let size = u32::from_le_bytes(e[8..12].try_into().unwrap()) as usize;
        let off = u32::from_le_bytes(e[12..16].try_into().unwrap()) as usize;
        group.extend_from_slice(&e[0..12]);
        group.extend_from_slice(&((i + 1) as u16).to_le_bytes());
        images.push(ico[off..off + size].to_vec());
    }
    let file_name = exe.file_name().unwrap().to_string_lossy().to_string();
    let version = version_resource(desc, &file_name);

    let wide: Vec<u16> = exe.as_os_str().to_string_lossy().encode_utf16().chain([0]).collect();
    let id = |n: usize| PCWSTR(n as *const u16);
    const RT_ICON: usize = 3;
    const RT_GROUP_ICON: usize = 14;
    const RT_VERSION: usize = 16;
    const LANG: u16 = 0x0409;
    unsafe {
        let h = BeginUpdateResourceW(PCWSTR(wide.as_ptr()), BOOL(0)).expect("BeginUpdateResource");
        for (i, img) in images.iter().enumerate() {
            UpdateResourceW(h, id(RT_ICON), id(i + 1), LANG, Some(img.as_ptr().cast()), img.len() as u32).expect("icon");
        }
        UpdateResourceW(h, id(RT_GROUP_ICON), id(1), LANG, Some(group.as_ptr().cast()), group.len() as u32).expect("group");
        UpdateResourceW(h, id(RT_VERSION), id(1), LANG, Some(version.as_ptr().cast()), version.len() as u32).expect("version");
        EndUpdateResourceW(h, BOOL(0)).expect("EndUpdateResource");
    }
    println!("stamped {} ({count} icon images, version {})", exe.display(), env!("CARGO_PKG_VERSION"));
}

// ----------------------------------------------------------------- ipc ----

/// Send `{"version":1,"id":1,"body":<body>}` to the service and print the reply.
fn ipc(body: &str) {
    use std::io::{Read, Write};
    // "-" reads the body from stdin (Windows PowerShell 5.1 mangles quotes in native arguments).
    let mut stdin_body = String::new();
    let body = if body == "-" {
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut stdin_body).expect("stdin");
        stdin_body.trim_start_matches('\u{feff}').trim()
    } else {
        body
    };
    let body: serde_json::Value = serde_json::from_str(body).expect("body must be JSON");
    let req = serde_json::json!({ "version": 1, "id": 1, "body": body });
    let data = serde_json::to_vec(&req).unwrap();
    let mut pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\pipe\MultiVpnManager.v1")
        .unwrap_or_else(|e| panic!("service pipe: {e}"));
    pipe.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
    pipe.write_all(&data).unwrap();
    let mut hdr = [0u8; 4];
    pipe.read_exact(&mut hdr).unwrap();
    let mut buf = vec![0u8; u32::from_le_bytes(hdr) as usize];
    pipe.read_exact(&mut buf).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
    println!("{}", serde_json::to_string_pretty(&v["body"]).unwrap());
}
