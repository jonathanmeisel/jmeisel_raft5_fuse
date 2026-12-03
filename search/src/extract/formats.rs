//! The one table of file extensions: for each, the format that reads it
//! (`Format`) and the sort of file filters call it (`FileType`).
//!
//! - An extension is in one row only.
//! - A format with no reader here (`Format::Other`) still has a type, so
//!   `type:archive` finds zips by name.
//! - To read a new format: add a reader (`reader.rs`) and its row here.

use super::Format;
use crate::filter::FileType;

/// Extensions that one format reads and that filters call one type.
pub struct Row {
    pub extensions: &'static [&'static str],
    pub format: Format,
    pub file_type: FileType,
    /// The reader version (`READER`) from which `format` reads these
    /// extensions, if later than its reader's own version: files of these
    /// read before are read again.
    pub since: u32,
}

const fn row(extensions: &'static [&'static str], format: Format, file_type: FileType) -> Row {
    Row {
        extensions,
        format,
        file_type,
        since: 0,
    }
}

const fn since(version: u32, r: Row) -> Row {
    Row {
        since: version,
        ..r
    }
}

use FileType as T;
use Format as F;

pub const FORMATS: &[Row] = &[
    // Pictures.
    row(
        &["jpg", "jpeg", "heic", "heif", "png", "webp", "tif", "tiff"],
        F::Photo,
        T::Photo,
    ),
    since(5, row(&["gif", "bmp"], F::Photo, T::Photo)),
    since(
        5,
        row(
            &["arw", "dng", "cr2", "nef", "orf", "rw2", "pef"],
            F::Raw,
            T::Photo,
        ),
    ),
    row(&["avif", "cr3", "raf"], F::Other, T::Photo),
    // Video and sound.
    row(
        &["mp4", "mov", "m4v", "3gp", "mkv", "webm", "avi", "mts"],
        F::Video,
        T::Video,
    ),
    row(&["wmv", "mpg", "mpeg"], F::Other, T::Video),
    row(
        &["mp3", "m4a", "aac", "flac", "ogg", "oga", "opus", "wav"],
        F::Audio,
        T::Audio,
    ),
    row(&["wma", "aif", "aiff"], F::Other, T::Audio),
    // Documents.
    row(&["pdf"], F::Pdf, T::Pdf),
    row(&["html", "htm"], F::Html, T::Document),
    row(&["xhtml"], F::Html, T::Other),
    row(&["docx"], F::Docx, T::Document),
    row(&["docm"], F::Docx, T::Other),
    row(&["pptx"], F::Pptx, T::Presentation),
    row(&["xlsx"], F::Xlsx, T::Spreadsheet),
    row(&["xlsm"], F::Xlsx, T::Other),
    row(&["odt"], F::OpenDocument, T::Document),
    row(&["odp"], F::OpenDocument, T::Presentation),
    row(&["ods"], F::OpenDocument, T::Spreadsheet),
    row(
        &["txt", "md", "markdown", "tex", "org", "rst"],
        F::Plain,
        T::Document,
    ),
    row(&["rtf", "doc", "pages", "epub"], F::Other, T::Document),
    row(&["csv", "tsv"], F::Plain, T::Spreadsheet),
    row(&["xls", "numbers"], F::Other, T::Spreadsheet),
    row(&["ppt", "key"], F::Other, T::Presentation),
    // Source code and other plain text.
    row(
        &[
            "json", "yaml", "yml", "toml", "sh", "py", "js", "ts", "rs", "go", "c", "h", "cc",
            "cpp", "hpp", "java", "kt", "swift", "rb", "php", "lua", "sql", "css",
        ],
        F::Plain,
        T::Code,
    ),
    row(&["ipynb"], F::Other, T::Code),
    row(
        &[
            "log", "ini", "conf", "cfg", "env", "bash", "zsh", "mjs", "pl", "xml", "srt", "vtt",
            "eml",
        ],
        F::Plain,
        T::Other,
    ),
    // Tracks and archives.
    row(&["gpx"], F::Gpx, T::Track),
    row(&["tcx"], F::Tcx, T::Track),
    row(&["fit", "kml"], F::Other, T::Track),
    row(
        &["zip", "tar", "gz", "tgz", "7z", "rar", "bz2", "xz", "zst"],
        F::Other,
        T::Archive,
    ),
];

/// The lower-case extension of file `name`, or "".
pub fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// The row of extension `ext` (lower case), if it has one.
pub fn row_of(ext: &str) -> Option<&'static Row> {
    FORMATS.iter().find(|r| r.extensions.contains(&ext))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table gives each extension the format and type that the
    /// separate lists it replaced gave, and photos for GIF, BMP and RAW.
    #[test]
    fn the_table_keeps_the_old_formats_and_types() {
        let formats: &[(&[&str], Format)] = &[
            (&["html", "htm", "xhtml"], F::Html),
            (&["docx", "docm"], F::Docx),
            (&["pptx"], F::Pptx),
            (&["xlsx", "xlsm"], F::Xlsx),
            (&["odt", "odp", "ods"], F::OpenDocument),
            (&["gpx"], F::Gpx),
            (&["tcx"], F::Tcx),
            (&["pdf"], F::Pdf),
            (
                &[
                    "jpg", "jpeg", "heic", "heif", "png", "webp", "tif", "tiff", "gif", "bmp",
                ],
                F::Photo,
            ),
            (&["arw", "dng", "cr2", "nef", "orf", "rw2", "pef"], F::Raw),
            (
                &["mp4", "mov", "m4v", "3gp", "mkv", "webm", "avi", "mts"],
                F::Video,
            ),
            (
                &["mp3", "m4a", "aac", "flac", "ogg", "oga", "opus", "wav"],
                F::Audio,
            ),
            (
                &[
                    "txt", "md", "markdown", "log", "csv", "tsv", "json", "yaml", "yml", "toml",
                    "ini", "conf", "cfg", "env", "sh", "bash", "zsh", "py", "js", "mjs", "ts",
                    "rs", "go", "c", "h", "cc", "cpp", "hpp", "java", "kt", "swift", "rb", "php",
                    "pl", "lua", "sql", "css", "xml", "tex", "srt", "vtt", "eml", "org", "rst",
                ],
                F::Plain,
            ),
        ];
        let types: &[(&[&str], FileType)] = &[
            (
                &[
                    "jpg", "jpeg", "heic", "heif", "png", "webp", "tif", "tiff", "gif", "bmp",
                    "avif", "dng", "cr2", "cr3", "nef", "arw", "raf", "orf", "rw2", "pef",
                ],
                T::Photo,
            ),
            (&["gpx", "tcx", "fit", "kml"], T::Track),
            (&["pdf"], T::Pdf),
            (
                &[
                    "mp4", "mov", "m4v", "3gp", "mkv", "webm", "avi", "wmv", "mpg", "mpeg", "mts",
                ],
                T::Video,
            ),
            (
                &[
                    "mp3", "m4a", "aac", "flac", "ogg", "oga", "opus", "wav", "wma", "aif", "aiff",
                ],
                T::Audio,
            ),
            (
                &[
                    "txt", "md", "markdown", "rtf", "doc", "docx", "odt", "html", "htm", "pages",
                    "tex", "epub", "org", "rst",
                ],
                T::Document,
            ),
            (
                &["xls", "xlsx", "ods", "csv", "tsv", "numbers"],
                T::Spreadsheet,
            ),
            (&["ppt", "pptx", "odp", "key"], T::Presentation),
            (
                &["zip", "tar", "gz", "tgz", "7z", "rar", "bz2", "xz", "zst"],
                T::Archive,
            ),
            (
                &[
                    "rs", "py", "js", "ts", "go", "c", "h", "cc", "cpp", "hpp", "java", "kt", "rb",
                    "sh", "json", "yaml", "yml", "toml", "css", "sql", "swift", "php", "lua",
                    "ipynb",
                ],
                T::Code,
            ),
        ];
        let old_format = |e: &str| {
            formats
                .iter()
                .find(|(l, _)| l.contains(&e))
                .map_or(F::Other, |(_, f)| *f)
        };
        let old_type = |e: &str| {
            types
                .iter()
                .find(|(l, _)| l.contains(&e))
                .map_or(T::Other, |(_, t)| *t)
        };
        let mut all: Vec<&str> = FORMATS
            .iter()
            .flat_map(|r| r.extensions.iter().copied())
            .collect();
        all.extend(formats.iter().flat_map(|(l, _)| l.iter().copied()));
        all.extend(types.iter().flat_map(|(l, _)| l.iter().copied()));
        all.push("unknown");
        for e in all {
            let row = row_of(e);
            assert_eq!(row.map_or(F::Other, |r| r.format), old_format(e), "{e}");
            assert_eq!(row.map_or(T::Other, |r| r.file_type), old_type(e), "{e}");
        }
    }

    #[test]
    fn each_extension_is_in_one_row() {
        let mut seen = std::collections::HashSet::new();
        for r in FORMATS {
            for e in r.extensions {
                assert!(seen.insert(*e), "{e} is in two rows");
                assert_eq!(*e, e.to_ascii_lowercase());
            }
        }
    }
}
