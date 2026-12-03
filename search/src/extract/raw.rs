//! RAW photos built like TIFF files (Sony ARW, DNG, Canon CR2, Nikon NEF,
//! Olympus ORF, Panasonic RW2, Pentax PEF): their EXIF data, and the
//! preview picture the camera put inside them.
//!
//! - **No RAW decoding:** the sensor data is never read. Nearly every RAW
//!   file holds a JPEG preview (often full size), which is what gets
//!   embedded, thumbnailed and read for text. A file with only a small
//!   uncompressed thumbnail gives that, as a BMP. One with neither (some
//!   phone DNGs) is indexed by its EXIF data and name.
//! - **Read in ranges:** the head (`HEAD` bytes) holds the first IFD and
//!   the EXIF data; further rounds read IFDs beyond it, then the preview.
//!   A 60 MB file costs about the head and one preview.
//! - **Turned upright:** the RAW file's EXIF orientation applies to its
//!   preview, which often has none of its own. It is written into the
//!   preview (an EXIF segment), so everything that reads the picture turns
//!   it the same way.
//! - **Damaged files:** offsets are checked against the file's size, IFDs
//!   are visited once (no loops), and their number is capped.

use std::borrow::Cow;

use super::reader::{Input, Reader, Reads};
use super::{Extracted, photo};
use crate::geo::Places;

/// The bytes read first: the first IFD and the EXIF data are in them in
/// every camera's files seen.
pub const HEAD: u64 = 256 << 10;
/// The bytes read for an IFD beyond what was read: enough for its entries.
const IFD_READ: u64 = 4 << 10;
/// The most IFDs walked in one file.
const MAX_IFDS: usize = 32;
/// The largest preview read. A bigger "preview" is the sensor data.
const MAX_PREVIEW: u64 = 16 << 20;
/// The largest uncompressed thumbnail taken, on its long side.
const MAX_THUMB_SIDE: u32 = 1024;

// TIFF tags.
const NEW_SUBFILE_TYPE: u16 = 254;
const WIDTH: u16 = 256;
const HEIGHT: u16 = 257;
const BITS: u16 = 258;
const COMPRESSION: u16 = 259;
const PHOTOMETRIC: u16 = 262;
const STRIP_OFFSETS: u16 = 273;
const SAMPLES: u16 = 277;
const STRIP_COUNTS: u16 = 279;
const PLANAR: u16 = 284;
const SUB_IFDS: u16 = 330;
const JPEG_OFFSET: u16 = 513;
const JPEG_LENGTH: u16 = 514;
/// Panasonic RW2's whole JPEG, in IFD0.
const JPG_FROM_RAW: u16 = 0x2E;
/// Canon CR2's slices of its sensor data, which is also "JPEG".
const CR2_SLICES: u16 = 0xC640;

/// Sensor data, by its photometric interpretation: CFA and linear raw.
const SENSOR: &[u32] = &[32803, 32892, 34892];

/// Whether `head` starts like a TIFF-built RAW file, and its byte order
/// (`true` for little-endian).
fn byte_order(head: &[u8]) -> Option<bool> {
    match head.get(0..4)? {
        b"II*\0" | b"IIRO" | b"IIRS" | b"IIU\0" => Some(true),
        b"MM\0*" => Some(false),
        _ => None,
    }
}

/// Reads numbers in one byte order.
#[derive(Clone, Copy)]
struct Order(bool);

impl Order {
    fn u16(self, b: &[u8]) -> u16 {
        let b = [b[0], b[1]];
        if self.0 {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    }

    fn u32(self, b: &[u8]) -> u32 {
        let b = [b[0], b[1], b[2], b[3]];
        if self.0 {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    }

    fn put_u32(self, b: &mut [u8], v: u32) {
        b[..4].copy_from_slice(&if self.0 {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        });
    }
}

/// One IFD entry.
#[derive(Clone, Copy)]
struct Entry {
    tag: u16,
    kind: u16,
    count: u32,
    /// The value's 4 bytes: the value itself if it fits, else its offset.
    field: [u8; 4],
}

impl Entry {
    fn unit(&self) -> u64 {
        match self.kind {
            3 | 8 => 2,
            4 | 9 | 11 | 13 => 4,
            5 | 10 | 12 => 8,
            _ => 1,
        }
    }

    fn len(&self) -> u64 {
        self.unit() * u64::from(self.count)
    }

    /// The first value, if it is a whole number that fits in the field.
    fn first(&self, o: Order) -> Option<u32> {
        match self.kind {
            3 => Some(u32::from(o.u16(&self.field))),
            4 | 13 => Some(o.u32(&self.field)),
            1 | 7 => Some(u32::from(self.field[0])),
            _ => None,
        }
    }

    /// The values (shorts or longs), from the field or from `got`.
    /// `Err` with the range to read if they aren't read yet.
    fn values(&self, o: Order, got: &Input) -> Result<Vec<u32>, (u64, u64)> {
        let len = self.len();
        if !matches!(self.kind, 3 | 4 | 13) || self.count > 4096 {
            return Ok(Vec::new());
        }
        let bytes: Cow<[u8]> = if len <= 4 {
            Cow::Owned(self.field[..len as usize].to_vec())
        } else {
            let at = u64::from(o.u32(&self.field));
            if at.checked_add(len).is_none_or(|end| end > got.size) {
                return Ok(Vec::new());
            }
            match got.get(at, len) {
                Some(b) => Cow::Borrowed(b),
                None => return Err((at, len)),
            }
        };
        let unit = self.unit() as usize;
        Ok(bytes
            .chunks_exact(unit)
            .map(|c| {
                if unit == 2 {
                    u32::from(o.u16(c))
                } else {
                    o.u32(c)
                }
            })
            .collect())
    }
}

/// An IFD's entries at `at`, or the range to read for them.
fn ifd(o: Order, got: &Input, at: u64) -> Result<(Vec<Entry>, u64), (u64, u64)> {
    let size = got.size;
    if at < 8 || at + 2 > size {
        return Ok((Vec::new(), 0));
    }
    let want = |len: u64| (at, len.min(size - at));
    let n = match got.get(at, 2) {
        Some(b) => u64::from(o.u16(b)),
        None => return Err(want(IFD_READ)),
    };
    let len = 2 + 12 * n + 4;
    let Some(b) = got.get(at, len.min(size - at)) else {
        return Err(want(len.max(IFD_READ)));
    };
    let entries = b
        .get(2..2 + 12 * n as usize)
        .unwrap_or(&[])
        .as_chunks::<12>()
        .0
        .iter()
        .map(|e| Entry {
            tag: o.u16(&e[0..2]),
            kind: o.u16(&e[2..4]),
            count: o.u32(&e[4..8]),
            field: [e[8], e[9], e[10], e[11]],
        })
        .collect();
    let next = b
        .get(2 + 12 * n as usize..)
        .filter(|r| r.len() >= 4)
        .map_or(0, |r| u64::from(o.u32(r)));
    Ok((entries, next))
}

/// A picture inside a RAW file.
#[derive(Debug, Clone, PartialEq)]
enum Preview {
    /// A JPEG, in one or more pieces (offset, length) one after another.
    Jpeg {
        pieces: Vec<(u64, u64)>,
        pixels: u64,
    },
    /// Uncompressed 8-bit RGB, one strip.
    Rgb { at: u64, width: u32, height: u32 },
}

impl Preview {
    fn pixels(&self) -> u64 {
        match self {
            Preview::Jpeg { pixels, .. } => *pixels,
            Preview::Rgb { width, height, .. } => u64::from(*width) * u64::from(*height),
        }
    }

    /// The ranges it is read from.
    fn ranges(&self) -> Vec<(u64, u64)> {
        match self {
            Preview::Jpeg { pieces, .. } => pieces.clone(),
            Preview::Rgb { at, width, height } => {
                vec![(*at, u64::from(*width) * u64::from(*height) * 3)]
            }
        }
    }
}

/// What walking a file's IFDs found: its previews and the size of its
/// largest image (the sensor's), or the range to read to go on.
enum Walked {
    Need(u64, u64),
    Found(Vec<Preview>, (u32, u32)),
}

/// The previews an IFD describes.
fn previews_in(o: Order, got: &Input, entries: &[Entry]) -> Result<Vec<Preview>, (u64, u64)> {
    let find = |tag| entries.iter().find(|e| e.tag == tag);
    let first = |tag| find(tag).and_then(|e| e.first(o));
    let mut out = Vec::new();
    let sensor =
        first(PHOTOMETRIC).is_some_and(|p| SENSOR.contains(&p)) || find(CR2_SLICES).is_some();
    if sensor {
        return Ok(out);
    }
    let width = first(WIDTH).unwrap_or(0);
    let height = first(HEIGHT).unwrap_or(0);
    // A JPEG's size in pixels, guessed from its bytes when the IFD doesn't
    // say: about 2 bits a pixel.
    let pixels = |len: u64| {
        if width > 0 && height > 0 {
            u64::from(width) * u64::from(height)
        } else {
            len * 4
        }
    };
    if let (Some(at), Some(len)) = (first(JPEG_OFFSET), first(JPEG_LENGTH))
        && len > 0
    {
        let len = u64::from(len);
        out.push(Preview::Jpeg {
            pieces: vec![(u64::from(at), len)],
            pixels: pixels(len),
        });
    }
    if let Some(e) = find(JPG_FROM_RAW)
        && e.kind == 7
        && e.count > 4
    {
        let len = e.len();
        out.push(Preview::Jpeg {
            pieces: vec![(u64::from(o.u32(&e.field)), len)],
            pixels: pixels(len),
        });
    }
    let compression = first(COMPRESSION).unwrap_or(1);
    if let (Some(offsets), Some(counts)) = (find(STRIP_OFFSETS), find(STRIP_COUNTS)) {
        let offsets = offsets.values(o, got)?;
        let counts = counts.values(o, got)?;
        if offsets.len() == counts.len() && !offsets.is_empty() {
            let pieces: Vec<(u64, u64)> = offsets
                .iter()
                .zip(&counts)
                .map(|(a, c)| (u64::from(*a), u64::from(*c)))
                .collect();
            let total: u64 = pieces.iter().map(|p| p.1).sum();
            let samples = first(SAMPLES).unwrap_or(1);
            let bits = find(BITS)
                .map(|e| e.values(o, got))
                .transpose()?
                .unwrap_or_default();
            match compression {
                6 | 7 => out.push(Preview::Jpeg {
                    pieces,
                    pixels: pixels(total),
                }),
                1 if first(PHOTOMETRIC) == Some(2)
                    && samples == 3
                    && bits.iter().all(|b| *b == 8)
                    && first(PLANAR).unwrap_or(1) == 1
                    && pieces.len() == 1
                    && width > 0
                    && height > 0
                    && width.max(height) <= MAX_THUMB_SIDE
                    && total >= u64::from(width) * u64::from(height) * 3 =>
                {
                    out.push(Preview::Rgb {
                        at: pieces[0].0,
                        width,
                        height,
                    })
                }
                _ => {}
            }
        }
    }
    let _ = first(NEW_SUBFILE_TYPE);
    Ok(out)
}

/// Walks the IFDs: the chain from the header, and each one's SubIFDs.
fn walk(got: &Input) -> Walked {
    let Some(little) = byte_order(got.bytes()) else {
        return Walked::Found(Vec::new(), (0, 0));
    };
    let o = Order(little);
    let head = got.bytes();
    if head.len() < 8 {
        return Walked::Found(Vec::new(), (0, 0));
    }
    let mut todo = vec![u64::from(o.u32(&head[4..8]))];
    let mut seen = Vec::new();
    let mut found = Vec::new();
    let mut largest = (0u32, 0u32);
    while let Some(at) = todo.pop() {
        if at == 0 || seen.contains(&at) || seen.len() >= MAX_IFDS {
            continue;
        }
        seen.push(at);
        let (entries, next) = match ifd(o, got, at) {
            Ok(r) => r,
            Err((a, l)) => return Walked::Need(a, l),
        };
        match previews_in(o, got, &entries) {
            Ok(p) => found.extend(p),
            Err((a, l)) => return Walked::Need(a, l),
        }
        let first = |tag| {
            entries
                .iter()
                .find(|e| e.tag == tag)
                .and_then(|e| e.first(o))
        };
        if let (Some(w), Some(h)) = (first(WIDTH), first(HEIGHT))
            && u64::from(w) * u64::from(h) > u64::from(largest.0) * u64::from(largest.1)
        {
            largest = (w, h);
        }
        if let Some(subs) = entries.iter().find(|e| e.tag == SUB_IFDS) {
            match subs.values(o, got) {
                Ok(v) => todo.extend(v.into_iter().map(u64::from)),
                Err((a, l)) => return Walked::Need(a, l),
            }
        }
        todo.push(next);
    }
    Walked::Found(found, largest)
}

/// The preview to use: the largest that fits within the file and the
/// size cap.
fn best(got: &Input, found: Vec<Preview>) -> Option<Preview> {
    found
        .into_iter()
        .filter(|p| {
            let ranges = p.ranges();
            let total: u64 = ranges.iter().map(|r| r.1).sum();
            total > 0
                && total <= MAX_PREVIEW
                && ranges
                    .iter()
                    .all(|(a, l)| a.checked_add(*l).is_some_and(|end| end <= got.size))
        })
        .max_by_key(Preview::pixels)
}

/// The EXIF IFDs' pointers: the EXIF, GPS and interoperability IFDs.
const EXIF_IFDS: &[u16] = &[0x8769, 0x8825, 0xA005];

/// The head as a TIFF file that EXIF readers take whole, though it is only
/// the start of the file:
/// - ORF's and RW2's own magic numbers become TIFF's;
/// - a value beyond the head (a maker note, strip offsets) is emptied, as
///   is the pointer to IFD1, since one such value fails the whole read.
fn exif_view(head: &[u8]) -> Vec<u8> {
    let mut b = head.to_vec();
    if matches!(b.get(0..4), Some(b"IIRO" | b"IIRS" | b"IIU\0")) {
        b[2..4].copy_from_slice(b"*\0");
    }
    let Some(little) = byte_order(&b) else {
        return b;
    };
    let o = Order(little);
    let mut todo = vec![(o.u32(&b[4..8]) as usize, true)];
    let mut seen = Vec::new();
    while let Some((at, first)) = todo.pop() {
        if at < 8 || seen.contains(&at) || seen.len() >= 8 {
            continue;
        }
        seen.push(at);
        let Some(n) = b.get(at..at + 2).map(|x| usize::from(o.u16(x))) else {
            continue;
        };
        let end = at + 2 + 12 * n;
        if end + 4 > b.len() {
            // Its entries run past the head: none of it is read.
            b[at..at + 2].fill(0);
            continue;
        }
        for i in 0..n {
            let e = at + 2 + 12 * i;
            let entry = Entry {
                tag: o.u16(&b[e..e + 2]),
                kind: o.u16(&b[e + 2..e + 4]),
                count: o.u32(&b[e + 4..e + 8]),
                field: [b[e + 8], b[e + 9], b[e + 10], b[e + 11]],
            };
            let len = entry.len();
            if len > 4 && u64::from(o.u32(&entry.field)) + len > b.len() as u64 {
                o.put_u32(&mut b[e + 4..e + 8], 0);
            } else if EXIF_IFDS.contains(&entry.tag) {
                todo.push((o.u32(&entry.field) as usize, false));
            }
        }
        if first {
            o.put_u32(&mut b[end..end + 4], 0);
        }
    }
    b
}

/// `jpeg` with an EXIF segment saying `orientation`, unless it has an
/// EXIF segment of its own.
fn with_orientation(jpeg: Cow<'_, [u8]>, orientation: u16) -> Cow<'_, [u8]> {
    if !(2..=8).contains(&orientation) || !jpeg.starts_with(&[0xFF, 0xD8]) {
        return jpeg;
    }
    // Its own EXIF segment, if one comes first among its APP segments.
    let mut at = 2;
    while let Some(&[0xFF, marker, hi, lo]) = jpeg.get(at..at + 4) {
        if !(0xE0..=0xEF).contains(&marker) {
            break;
        }
        if marker == 0xE1 && jpeg.get(at + 4..at + 10) == Some(b"Exif\0\0") {
            return jpeg;
        }
        at += 2 + usize::from(u16::from_be_bytes([hi, lo]));
    }
    // "Exif\0\0", then a little-endian TIFF with one IFD of one entry.
    let mut exif = b"Exif\0\0II*\0\x08\0\0\0\x01\0".to_vec();
    exif.extend_from_slice(&0x0112u16.to_le_bytes());
    exif.extend_from_slice(&3u16.to_le_bytes());
    exif.extend_from_slice(&1u32.to_le_bytes());
    exif.extend_from_slice(&orientation.to_le_bytes());
    exif.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let mut out = Vec::with_capacity(jpeg.len() + exif.len() + 4);
    out.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE1]);
    out.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&exif);
    out.extend_from_slice(&jpeg[2..]);
    Cow::Owned(out)
}

/// 8-bit RGB pixels as a BMP file (rows bottom up, BGR, padded to 4).
fn bmp(rgb: &[u8], width: u32, height: u32) -> Vec<u8> {
    let row = (width as usize * 3).div_ceil(4) * 4;
    let data = row * height as usize;
    let mut out = Vec::with_capacity(54 + data);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&((54 + data) as u32).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(height as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&24u16.to_le_bytes());
    out.extend_from_slice(&[0; 24]);
    for y in (0..height as usize).rev() {
        let line = &rgb[y * width as usize * 3..(y + 1) * width as usize * 3];
        for px in line.as_chunks::<3>().0 {
            out.extend_from_slice(&[px[2], px[1], px[0]]);
        }
        out.resize(out.len() + row - width as usize * 3, 0);
    }
    out
}

/// TIFF-built RAW photos.
pub struct Raw;

impl Reader for Raw {
    // New: RAW photos were indexed by name only before.
    fn version(&self) -> u32 {
        5
    }

    fn reads(&self) -> Reads {
        Reads::Ranges { head: HEAD }
    }

    fn more(&self, _: &str, got: &Input) -> Vec<(u64, u64)> {
        match walk(got) {
            Walked::Need(at, len) => vec![(at, len)],
            Walked::Found(found, _) => best(got, found)
                .map(|p| {
                    p.ranges()
                        .into_iter()
                        .filter(|(a, l)| got.get(*a, *l).is_none())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    fn extract(&self, name: &str, got: &Input, places: Option<&Places>) -> Option<Extracted> {
        byte_order(got.bytes())?;
        let mut info = photo::photo_info(&exif_view(got.bytes()));
        // Some cameras (Panasonic) put the EXIF data in the preview only.
        if info.when.is_none()
            && info.camera.is_none()
            && let Some(picture) = self.picture(got)
        {
            info = photo::photo_info(&picture);
        }
        let mut ex = info.extracted(places);
        // The sensor's size, not a thumbnail's.
        if let Walked::Found(_, (w, h)) = walk(got) {
            let (w, h) = if (5..=8).contains(&info.orientation) {
                (h, w)
            } else {
                (w, h)
            };
            let meta = &mut ex.extra.meta;
            if u64::from(w) * u64::from(h) > u64::from(meta.width) * u64::from(meta.height) {
                (meta.width, meta.height) = (w, h);
            }
        }
        let kind = super::formats::extension(name).to_ascii_uppercase();
        ex.text = ex.text.replacen("Photo", &format!("Photo, RAW {kind}"), 1);
        Some(ex)
    }

    fn picture<'a>(&self, got: &'a Input) -> Option<Cow<'a, [u8]>> {
        let Walked::Found(found, _) = walk(got) else {
            return None;
        };
        let orientation = photo::photo_info(&exif_view(got.bytes())).orientation;
        match best(got, found)? {
            Preview::Jpeg { pieces, .. } => {
                let jpeg: Cow<[u8]> = match pieces.as_slice() {
                    [(at, len)] => Cow::Borrowed(got.get(*at, *len)?),
                    _ => {
                        let mut out = Vec::new();
                        for (at, len) in &pieces {
                            out.extend_from_slice(got.get(*at, *len)?);
                        }
                        Cow::Owned(out)
                    }
                };
                jpeg.starts_with(&[0xFF, 0xD8])
                    .then(|| with_orientation(jpeg, orientation))
            }
            Preview::Rgb { at, width, height } => {
                let rgb = got.get(at, u64::from(width) * u64::from(height) * 3)?;
                Some(Cow::Owned(bmp(rgb, width, height)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::reader::MAX_ROUNDS;

    /// Writes a TIFF-built file by hand.
    struct W {
        b: Vec<u8>,
        o: Order,
    }

    const SHORT: u16 = 3;
    const LONG: u16 = 4;
    const ASCII: u16 = 2;
    const UNDEFINED: u16 = 7;

    impl W {
        fn new(little: bool, size: usize) -> Self {
            let mut b = vec![0; size];
            b[0..4].copy_from_slice(if little { b"II*\0" } else { b"MM\0*" });
            let mut w = W {
                b,
                o: Order(little),
            };
            w.u32(4, 8);
            w
        }

        fn u16(&mut self, at: usize, v: u16) {
            let v = if self.o.0 {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            self.b[at..at + 2].copy_from_slice(&v);
        }

        fn u32(&mut self, at: usize, v: u32) {
            let o = self.o;
            o.put_u32(&mut self.b[at..at + 4], v);
        }

        /// An IFD at `at`: (tag, kind, count, value or offset).
        fn ifd(&mut self, at: usize, entries: &[(u16, u16, u32, u32)], next: u32) {
            self.u16(at, entries.len() as u16);
            for (i, (tag, kind, count, value)) in entries.iter().enumerate() {
                let e = at + 2 + 12 * i;
                self.u16(e, *tag);
                self.u16(e + 2, *kind);
                self.u32(e + 4, *count);
                if *kind == SHORT && *count == 1 {
                    self.u16(e + 8, *value as u16);
                } else {
                    self.u32(e + 8, *value);
                }
            }
            self.u32(at + 2 + 12 * entries.len(), next);
        }

        fn put(&mut self, at: usize, bytes: &[u8]) {
            self.b[at..at + bytes.len()].copy_from_slice(bytes);
        }
    }

    /// A stand-in JPEG: its markers, no picture.
    const JPEG: &[u8] = b"\xFF\xD8\xFF\xDB\x00\x04\x00\x00\xFF\xD9";

    /// The file read as the indexer reads it, and the rounds it took.
    fn read(file: &[u8]) -> (Input, usize) {
        let mut got = Input::of_size(file.len() as u64);
        got.add(0, file[..file.len().min(HEAD as usize)].to_vec());
        let mut rounds = 1;
        for _ in 0..MAX_ROUNDS {
            let want = Raw.more("x.arw", &got);
            if want.is_empty() {
                break;
            }
            rounds += 1;
            for (at, len) in want {
                assert!(at + len <= file.len() as u64, "{at}+{len} is past the end");
                got.add(at, file[at as usize..(at + len) as usize].to_vec());
            }
        }
        (got, rounds)
    }

    /// An ARW-like file: IFD0 with the camera, date and orientation, and a
    /// JPEG preview beyond the head.
    fn arw(orientation: u32) -> Vec<u8> {
        let mut w = W::new(true, 400_000);
        let preview = 300_000;
        w.put(200, b"SONY\0");
        w.put(220, b"ILCE-7M3\0");
        w.put(240, b"2024:06:12 09:15:02\0");
        w.put(preview, JPEG);
        w.ifd(
            8,
            &[
                (271, ASCII, 5, 200),
                (272, ASCII, 9, 220),
                (274, SHORT, 1, orientation),
                (306, ASCII, 20, 240),
                (JPEG_OFFSET, LONG, 1, preview as u32),
                (JPEG_LENGTH, LONG, 1, JPEG.len() as u32),
            ],
            0,
        );
        w.b
    }

    #[test]
    fn an_arw_preview_is_read_with_its_cameras_facts() {
        let file = arw(1);
        let (got, rounds) = read(&file);
        assert_eq!(rounds, 2, "the head, then the preview");
        assert!(got.read_len() < HEAD + 100);
        assert_eq!(Raw.picture(&got).as_deref(), Some(JPEG));
        let ex = Raw.extract("DSC00042.ARW", &got, None).unwrap();
        assert_eq!(ex.kind, crate::record::DocKind::Photo);
        assert!(
            ex.text.starts_with("Photo, RAW ARW, June 2024"),
            "{}",
            ex.text
        );
        assert_eq!(ex.extra.meta.camera, "SONY ILCE-7M3");
        assert!(ex.extra.when_ms > 0);
    }

    /// The RAW file's orientation is written into its preview, so whatever
    /// reads the picture turns it upright.
    #[test]
    fn a_turned_raw_photos_preview_says_so() {
        let (got, _) = read(&arw(6));
        let picture = Raw.picture(&got).unwrap();
        assert!(picture.starts_with(&[0xFF, 0xD8, 0xFF, 0xE1]));
        assert!(picture.ends_with(&JPEG[2..]));
        assert_eq!(photo::photo_info(&picture).orientation, 6);
    }

    /// A DNG-like file, big-endian: a small RGB thumbnail in IFD0, and in
    /// its SubIFDs the sensor data and a larger JPEG preview, one of them
    /// beyond the head.
    fn dng(with_jpeg: bool) -> Vec<u8> {
        let mut w = W::new(false, 600_000);
        let (thumb, sensor_ifd, jpeg_ifd, jpeg) = (1_000usize, 400u32, 300_000u32, 500_000usize);
        w.put(2_000, &[0, 8, 0, 8, 0, 8]);
        w.u32(2_100, sensor_ifd);
        w.u32(2_104, jpeg_ifd);
        w.put(2_200, b"Google\0");
        let (tw, th) = (16u32, 12u32);
        let rgb: Vec<u8> = (0..tw * th).flat_map(|i| [i as u8, 0, 255]).collect();
        w.put(thumb, &rgb);
        w.ifd(
            8,
            &[
                (NEW_SUBFILE_TYPE, LONG, 1, 1),
                (WIDTH, LONG, 1, tw),
                (HEIGHT, LONG, 1, th),
                (BITS, SHORT, 3, 2_000),
                (COMPRESSION, SHORT, 1, 1),
                (PHOTOMETRIC, SHORT, 1, 2),
                (271, ASCII, 7, 2_200),
                (STRIP_OFFSETS, LONG, 1, thumb as u32),
                (SAMPLES, SHORT, 1, 3),
                (STRIP_COUNTS, LONG, 1, tw * th * 3),
                (SUB_IFDS, LONG, 2, 2_100),
            ],
            0,
        );
        w.ifd(
            sensor_ifd as usize,
            &[
                (WIDTH, LONG, 1, 4000),
                (HEIGHT, LONG, 1, 3000),
                (COMPRESSION, SHORT, 1, 7),
                (PHOTOMETRIC, SHORT, 1, 32803),
                (STRIP_OFFSETS, LONG, 1, 550_000),
                (STRIP_COUNTS, LONG, 1, 40_000),
            ],
            0,
        );
        if with_jpeg {
            w.put(jpeg, JPEG);
            w.ifd(
                jpeg_ifd as usize,
                &[
                    (WIDTH, LONG, 1, 1024),
                    (HEIGHT, LONG, 1, 768),
                    (COMPRESSION, SHORT, 1, 7),
                    (PHOTOMETRIC, SHORT, 1, 6),
                    (STRIP_OFFSETS, LONG, 1, jpeg as u32),
                    (STRIP_COUNTS, LONG, 1, JPEG.len() as u32),
                ],
                0,
            );
        }
        w.b
    }

    #[test]
    fn a_dngs_largest_preview_is_found_in_its_sub_ifds() {
        let (got, rounds) = read(&dng(true));
        assert_eq!(rounds, 3, "the head, the SubIFD beyond it, the preview");
        assert_eq!(Raw.picture(&got).as_deref(), Some(JPEG));
        let ex = Raw.extract("PXL.dng", &got, None).unwrap();
        // The sensor's size, not the thumbnail's or the preview's.
        assert_eq!((ex.extra.meta.width, ex.extra.meta.height), (4000, 3000));
        // The sensor data itself is never read.
        assert!(got.get(550_000, 40_000).is_none());
    }

    /// With no JPEG preview, the RGB thumbnail is given as a BMP.
    #[test]
    fn an_uncompressed_thumbnail_becomes_a_bmp() {
        let (got, _) = read(&dng(false));
        let bmp = Raw.picture(&got).unwrap();
        assert!(bmp.starts_with(b"BM"));
        assert_eq!(u32::from_le_bytes(bmp[18..22].try_into().unwrap()), 16);
        assert_eq!(u32::from_le_bytes(bmp[22..26].try_into().unwrap()), 12);
        // The last row comes first, blue-green-red: pixel (0, 11) is RGB
        // (176, 0, 255).
        assert_eq!(&bmp[54..57], &[255, 0, 176]);
    }

    /// A value beyond the head (a maker note) doesn't lose the facts that
    /// are in it.
    #[test]
    fn values_beyond_the_head_dont_lose_the_rest() {
        let mut file = arw(1);
        let mut w = W {
            b: std::mem::take(&mut file),
            o: Order(true),
        };
        w.ifd(
            8,
            &[
                (271, ASCII, 5, 200),
                (272, ASCII, 9, 220),
                (306, ASCII, 20, 240),
                (0x927C, UNDEFINED, 50_000, 350_000),
            ],
            390_000,
        );
        let (got, _) = read(&w.b);
        let ex = Raw.extract("a.arw", &got, None).unwrap();
        assert_eq!(ex.extra.meta.camera, "SONY ILCE-7M3");
    }

    /// Damaged files: loops, offsets past the end, cut-off files and
    /// absurd counts give no picture, and never panic.
    #[test]
    fn damaged_files_are_refused_without_a_panic() {
        // IFD0 points to itself.
        let mut w = W::new(true, 1_000);
        w.ifd(
            8,
            &[(JPEG_OFFSET, LONG, 1, 900_000), (JPEG_LENGTH, LONG, 1, 10)],
            8,
        );
        let (got, rounds) = read(&w.b);
        assert!(rounds <= 2);
        assert!(Raw.picture(&got).is_none());
        // Absurd counts, and offsets past the end.
        let mut w = W::new(false, 2_000);
        w.ifd(
            8,
            &[
                (STRIP_OFFSETS, LONG, u32::MAX, 4_000_000_000),
                (STRIP_COUNTS, LONG, u32::MAX, 4_000_000_000),
                (SUB_IFDS, LONG, 3, 3_000_000_000),
            ],
            u32::MAX,
        );
        let (got, _) = read(&w.b);
        assert!(Raw.picture(&got).is_none());
        // Cut short anywhere.
        let file = dng(true);
        for len in [0, 3, 8, 20, 100, 1_000, 310_000] {
            let (got, _) = read(&file[..len]);
            let _ = Raw.picture(&got);
            let _ = Raw.extract("a.dng", &got, None);
        }
        // Not a TIFF at all.
        let (got, _) = read(b"\xFF\xD8\xFF not raw");
        assert!(Raw.extract("a.dng", &got, None).is_none());
    }

    /// Writes `webapp/tests/fixtures/sample.dng`: a DNG-like file whose
    /// preview is the search crate's `lake.jpg`, taken by a made-up camera
    /// in June 2024. Run with `--ignored` to write it again.
    #[test]
    #[ignore]
    fn write_the_web_apps_raw_fixture() {
        const LAKE: &[u8] = include_bytes!("testdata/lake.jpg");
        let preview = 1024;
        let mut w = W::new(true, preview + LAKE.len());
        w.put(200, b"Example\0");
        w.put(220, b"Camera One\0");
        w.put(240, b"2024:06:12 09:15:02\0");
        w.put(preview, LAKE);
        w.ifd(
            8,
            &[
                (271, ASCII, 8, 200),
                (272, ASCII, 11, 220),
                (274, SHORT, 1, 1),
                (306, ASCII, 20, 240),
                (JPEG_OFFSET, LONG, 1, preview as u32),
                (JPEG_LENGTH, LONG, 1, LAKE.len() as u32),
            ],
            0,
        );
        let (got, _) = read(&w.b);
        assert_eq!(Raw.picture(&got).as_deref(), Some(LAKE));
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../webapp/tests/fixtures/sample.dng"
        );
        std::fs::write(path, &w.b).unwrap();
    }
}
