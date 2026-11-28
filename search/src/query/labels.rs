//! What the query labeller says each word of a query is, and how its
//! labels read as spans.
//!
//! - Each kind of span has a begin label (`B-`) and an inside label
//!   (`I-`); `O` is a word that is none: filler, and the cue words around
//!   spans ("of", "from", "taken in").
//! - The labeller's head scores `LABELS` in this order, so this list and
//!   a trained labeller go together: its file names them, and a client
//!   refuses one that names others.

/// The kinds of span.
pub const KINDS: [&str; 14] = [
    "TYPE",
    "TEXT",
    "DATE_TAKEN",
    "DATE_ADDED",
    "DATE_MODIFIED",
    "PLACE",
    "NEAR",
    "PERSON",
    "CAMERA",
    "MEASURE",
    "FOLDER",
    "VOLUME",
    "SORT",
    "NEG",
];

/// Every label: `O`, then each kind's begin and inside labels.
pub const LABELS: [&str; 29] = [
    "O",
    "B-TYPE",
    "I-TYPE",
    "B-TEXT",
    "I-TEXT",
    "B-DATE_TAKEN",
    "I-DATE_TAKEN",
    "B-DATE_ADDED",
    "I-DATE_ADDED",
    "B-DATE_MODIFIED",
    "I-DATE_MODIFIED",
    "B-PLACE",
    "I-PLACE",
    "B-NEAR",
    "I-NEAR",
    "B-PERSON",
    "I-PERSON",
    "B-CAMERA",
    "I-CAMERA",
    "B-MEASURE",
    "I-MEASURE",
    "B-FOLDER",
    "I-FOLDER",
    "B-VOLUME",
    "I-VOLUME",
    "B-SORT",
    "I-SORT",
    "B-NEG",
    "I-NEG",
];

/// For each of `LABELS`, its kind (an index into `KINDS`; none for `O`)
/// and whether it begins a span.
pub fn span_kinds() -> Vec<(Option<usize>, bool)> {
    LABELS
        .iter()
        .map(|l| match l.split_once('-') {
            Some((bi, kind)) => (KINDS.iter().position(|k| *k == kind), bi == "B"),
            None => (None, false),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_a_begin_and_an_inside_label() {
        let kinds = span_kinds();
        assert_eq!(kinds[0], (None, false));
        for (k, _) in KINDS.iter().enumerate() {
            assert!(kinds.contains(&(Some(k), true)));
            assert!(kinds.contains(&(Some(k), false)));
        }
        assert_eq!(LABELS.len(), 1 + 2 * KINDS.len());
    }
}
