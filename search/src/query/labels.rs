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

use super::dates::{self, Today};
use super::lexicon::{self, ENGLISH, Lexicon};
use super::{DateKind, Parsed, PlaceName, Vocabulary, date_term, measure, normal, term};
use crate::filter::{Clause, FileType, Filter, Sort, Term};

/// What the labeller said of one word: the word as typed, its label (an
/// index into `LABELS`) and how sure it was (the label's probability).
#[derive(Debug, Clone, PartialEq)]
pub struct Labelled {
    pub word: String,
    pub label: usize,
    pub confidence: f32,
}

/// The words of `query` with their labels, from what a labeller said of
/// "query: " + `query` (`starts`: whether each token starts a word;
/// `scores`: each token's label probabilities). A word's label is its
/// first token's likeliest. `None` if the words and tokens don't line up.
pub fn words_from_tokens(
    query: &str,
    starts: &[bool],
    scores: &[Vec<f32>],
) -> Option<Vec<Labelled>> {
    let words: Vec<&str> = query.split_whitespace().collect();
    // The first word is the model's "query:".
    let firsts: Vec<usize> = starts
        .iter()
        .enumerate()
        .filter(|(_, s)| **s)
        .map(|(i, _)| i)
        .skip(1)
        .collect();
    if firsts.len() != words.len() || scores.len() != starts.len() {
        return None;
    }
    words
        .iter()
        .zip(firsts)
        .map(|(w, t)| {
            let (label, p) = scores
                .get(t)?
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))?;
            Some(Labelled {
                word: w.to_string(),
                label,
                confidence: *p,
            })
        })
        .collect()
}

/// A run of words with one kind, from the labeller, and the word before
/// it (folded).
struct Span {
    kind: Option<usize>,
    words: Vec<String>,
    confidence: f32,
    before: Option<String>,
}

fn spans_of(words: &[Labelled]) -> Vec<Span> {
    let kinds = span_kinds();
    let mut out: Vec<Span> = Vec::new();
    let mut before: Option<String> = None;
    for w in words {
        let (kind, begins) = kinds.get(w.label).copied().unwrap_or((None, false));
        let continues = !begins && kind.is_some() && out.last().is_some_and(|s| s.kind == kind);
        if continues {
            let s = out.last_mut().expect("a span to continue");
            s.words.push(w.word.clone());
            s.confidence = s.confidence.min(w.confidence);
        } else {
            out.push(Span {
                kind,
                words: vec![w.word.clone()],
                confidence: w.confidence,
                before: before.clone(),
            });
        }
        before = Some(normal(&w.word));
    }
    out
}

/// Whether `word` (folded) ends a cue for a place: "from", "in", "near",
/// the "to" of "trip to".
fn ends_place_cue(lex: &Lexicon, word: &str) -> bool {
    lex.cues.iter().any(|(w, cue)| {
        matches!(
            cue,
            lexicon::Cue::In | lexicon::Cue::From | lexicon::Cue::Near | lexicon::Cue::At
        ) && w.last() == Some(&word)
    })
}

/// Words that describe a place rather than name it: "new york state".
const PLACE_DESCRIPTORS: &[&str] = &[
    "state", "city", "county", "province", "region", "area", "town", "country",
];

/// The place `words` (folded) name in `vocab`: as written, without
/// "the" or "my" before it, or without a word that describes it, and
/// each through an alias.
fn place_of<'a>(vocab: &'a Vocabulary, words: &[String]) -> Option<&'a PlaceName> {
    let trimmed: Vec<&str> = words
        .iter()
        .map(String::as_str)
        .skip_while(|w| matches!(*w, "the" | "my" | "our"))
        .collect();
    let mut names = vec![words.join(" "), trimmed.join(" ")];
    if let Some((last, rest)) = trimmed.split_last()
        && PLACE_DESCRIPTORS.contains(last)
        && !rest.is_empty()
    {
        names.push(rest.join(" "));
    }
    names.iter().find_map(|n| vocab.place(n))
}

enum Resolved {
    Term(Term),
    Sort(Sort),
}

/// Type words the rules leave alone, since they are often something else
/// ("vaccine shots"), but that the labeller tells apart.
const SURE_TYPES: &[(&[&str], FileType)] =
    &[(&["shots"], FileType::Photo), (&["snaps"], FileType::Photo)];

/// How far "near" reaches.
pub const NEAR_KM: f64 = 25.0;

fn type_term(what: lexicon::TypeWord) -> Term {
    match what {
        lexicon::TypeWord::Type(t) => term(Clause::Type(t), None),
        lexicon::TypeWord::Activity(a) => term(Clause::Activity(a), None),
        lexicon::TypeWord::Selfie => term(Clause::Selfie, None),
        lexicon::TypeWord::Shape(s) => term(Clause::Shape(s), None),
    }
}

/// What span `name` (a kind) of words `refs` (folded) filters by, if
/// it resolves.
fn resolve(
    name: &str,
    refs: &[&str],
    vocab: &Vocabulary,
    lex: &Lexicon,
    today: Today,
) -> Option<Resolved> {
    let norms: Vec<String> = refs.iter().map(|s| s.to_string()).collect();
    match name {
        "TYPE" => lex
            .types
            .iter()
            .find(|(t, _)| *t == refs)
            .map(|(_, what)| Resolved::Term(type_term(*what)))
            .or_else(|| {
                SURE_TYPES
                    .iter()
                    .find(|(t, _)| *t == refs)
                    .map(|(_, ty)| Resolved::Term(term(Clause::Type(*ty), None)))
            }),
        "DATE_TAKEN" | "DATE_ADDED" | "DATE_MODIFIED" => {
            let kind = match name {
                "DATE_ADDED" => DateKind::Added,
                "DATE_MODIFIED" => DateKind::Modified,
                _ => DateKind::Taken,
            };
            let whole = |w: &[&str]| {
                dates::read(w, today)
                    .filter(|(_, n)| *n == w.len())
                    .map(|(d, _)| d)
            };
            let mut with_in = vec!["in"];
            with_in.extend(refs);
            whole(refs)
                .or_else(|| whole(&with_in))
                .map(|d| Resolved::Term(date_term(d, kind, &refs.join(" "))))
        }
        "PLACE" | "NEAR" => {
            place_of(vocab, &norms).map(|p| match (name == "NEAR", vocab.centre(&p.shown)) {
                (true, Some((lat, lon))) => Resolved::Term(term(
                    Clause::Near {
                        lat,
                        lon,
                        km: NEAR_KM,
                    },
                    Some(format!("Near {}", p.shown)),
                )),
                _ => Resolved::Term(term(Clause::Place(p.value.clone()), Some(p.shown.clone()))),
            })
        }
        "PERSON" => {
            let n = norms.join(" ");
            let n = n.strip_suffix("'s").unwrap_or(&n).to_string();
            vocab
                .people
                .get(&n)
                .map(|who| Resolved::Term(term(Clause::By(who.clone()), None)))
        }
        "CAMERA" => {
            let kept: Vec<&str> = refs
                .iter()
                .copied()
                .filter(|w| !matches!(*w, "my" | "the" | "a" | "an" | "old"))
                .collect();
            (!kept.is_empty() && kept.iter().all(|w| vocab.camera_word(w)))
                .then(|| Resolved::Term(term(Clause::Camera(kept.join(" ")), None)))
        }
        "MEASURE" => measure(refs, lex)
            .filter(|f| f.len == refs.len())
            .and_then(|f| f.terms.into_iter().next())
            .map(Resolved::Term),
        "FOLDER" => Some(Resolved::Term(term(Clause::In(norms.join(" ")), None))),
        "VOLUME" => {
            let n = norms.join(" ");
            let n = n.strip_prefix("the ").unwrap_or(&n);
            let n = n.strip_suffix(" folder").unwrap_or(n);
            vocab
                .volumes
                .get(n)
                .map(|label| Resolved::Term(term(Clause::Volume(label.clone()), None)))
        }
        "SORT" => {
            let r: Vec<&str> = refs
                .iter()
                .copied()
                .filter(|w| *w != "the" && *w != "first")
                .collect();
            lex.sorts
                .iter()
                .find(|(s, _)| *s == r.as_slice())
                .map(|(_, s)| Resolved::Sort(*s))
        }
        _ => None,
    }
}

/// The filters and text of a query the labeller labelled, word by word.
///
/// - Terms typed in the syntax ("type:photo") are read first, as the
///   rules read them, whatever their labels.
/// - Each span goes to the code the rules use: the type words, the date
///   grammar, the vocabulary's places, people, cameras and volumes, the
///   measures and the sort words.
/// - A span the labeller is less than `min_confidence` sure of, or that
///   doesn't resolve, stays text: as with the rules, a missed filter
///   costs little, and a wrong one hides files.
/// - `NEG` makes the next span's term exclude what it matches. Text after
///   it can't be excluded yet (search can't exclude by meaning), so it is
///   left out of the text and kept in `Parsed::without`, rather than
///   searched for.
pub fn from_labels(
    words: &[Labelled],
    vocab: &Vocabulary,
    now_ms: u64,
    offset_ms: i64,
    min_confidence: f32,
) -> Parsed {
    let lex: &Lexicon = &ENGLISH;
    let today = Today::of(now_ms, offset_ms);
    let mut filter = Filter {
        offset_ms,
        ..Filter::default()
    };
    let mut text: Vec<String> = Vec::new();
    let mut without: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    // Typed terms, joined across words while a quote is open
    // (place:"New York").
    let mut rest: Vec<Labelled> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        if words[i].word.contains(':') {
            let mut joined = words[i].word.clone();
            let mut j = i + 1;
            while joined.matches('"').count() % 2 == 1 && j < words.len() {
                joined.push(' ');
                joined.push_str(&words[j].word);
                j += 1;
            }
            let (typed, left) = Filter::parse_syntax(&joined, offset_ms);
            if left.trim().is_empty() && (!typed.terms.is_empty() || typed.sort.is_some()) {
                for t in typed.terms {
                    filter.add(t);
                }
                filter.sort = typed.sort.or(filter.sort);
                i = j;
                continue;
            }
        }
        rest.push(words[i].clone());
        i += 1;
    }
    let mut negate = false;
    let spans = spans_of(&rest);
    let mut k = 0;
    while k < spans.len() {
        let span = &spans[k];
        k += 1;
        let Some(kind) = span.kind else {
            continue;
        };
        let name = KINDS[kind];
        if name == "NEG" {
            negate = true;
            continue;
        }
        let norms: Vec<String> = span.words.iter().map(|w| normal(w)).collect();
        let refs: Vec<&str> = norms.iter().map(String::as_str).collect();
        // A date cut in two ("thanksgiving" "2024"): read as one first.
        if name.starts_with("DATE_")
            && let Some(next) = spans.get(k)
            && next.kind == span.kind
            && span.confidence.min(next.confidence) >= min_confidence
        {
            let both: Vec<String> = norms
                .iter()
                .cloned()
                .chain(next.words.iter().map(|w| normal(w)))
                .collect();
            let both: Vec<&str> = both.iter().map(String::as_str).collect();
            if let Some(Resolved::Term(mut t)) = resolve(name, &both, vocab, lex, today) {
                t.not = negate;
                filter.add(t);
                negate = false;
                k += 1;
                continue;
            }
        }
        // A name that is also a common word ("georgia", "nice") is a
        // place only after a cue, as with the rules.
        let bare = name == "PLACE"
            && refs.len() == 1
            && lex.common.contains(&refs[0])
            && !span
                .before
                .as_deref()
                .is_some_and(|b| ends_place_cue(lex, b));
        let resolved = if span.confidence >= min_confidence && !bare {
            resolve(name, &refs, vocab, lex, today)
        } else {
            None
        };
        match resolved {
            Some(Resolved::Term(mut t)) => {
                t.not = negate;
                filter.add(t);
            }
            Some(Resolved::Sort(s)) => filter.sort = Some(s),
            None if negate && name == "TEXT" => without.extend(span.words.iter().cloned()),
            None => {
                for (w, n) in span.words.iter().zip(&norms) {
                    text.push(w.clone());
                    if !lex.stop.contains(&n.as_str()) && !lex.filler.contains(&n.as_str()) {
                        unknown.push(n.clone());
                    }
                }
            }
        }
        negate = false;
    }
    Parsed {
        filter,
        text: text.join(" "),
        unknown,
        without,
    }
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

    use crate::filter::days_from_civil;
    use crate::geo::Place;
    use crate::record::Meta;

    /// Friday 27 November 2026, at noon UTC.
    const NOW: u64 = (days_from_civil(2026, 11, 27) as u64) * 86_400_000 + 12 * 3_600_000;

    fn vocab() -> Vocabulary {
        let mut v = Vocabulary::default();
        let meta = Meta {
            places: vec![Place {
                town: Some("New York City".into()),
                region: Some("New York".into()),
                region_local: None,
                country: Some("United States".into()),
                code: Some("US".into()),
            }],
            camera: "Google Pixel 7".into(),
            added_by: "alice".into(),
            ..Meta::default()
        };
        v.add_located(&meta, Some((407_128, -740_060)));
        v
    }

    /// `query`, its words labelled `labels` (by kind, "-" for O), each as
    /// sure as `confidence`.
    fn labelled(query: &str, labels: &[&str], confidence: f32) -> Vec<Labelled> {
        let words: Vec<&str> = query.split_whitespace().collect();
        assert_eq!(words.len(), labels.len());
        let mut last = "-";
        words
            .iter()
            .zip(labels)
            .map(|(w, &l)| {
                let label = if l == "-" {
                    "O".to_string()
                } else if l == last {
                    format!("I-{l}")
                } else {
                    format!("B-{l}")
                };
                last = l;
                Labelled {
                    word: w.to_string(),
                    label: LABELS.iter().position(|x| *x == label).unwrap(),
                    confidence,
                }
            })
            .collect()
    }

    fn read(query: &str, labels: &[&str]) -> (String, String, Vec<String>) {
        let p = from_labels(&labelled(query, labels, 0.9), &vocab(), NOW, 0, 0.5);
        (p.filter.to_string(), p.text, p.without)
    }

    #[test]
    fn labelled_spans_become_filters_and_text() {
        assert_eq!(
            read(
                "pictures of cats taken last august in nyc",
                &[
                    "TYPE",
                    "-",
                    "TEXT",
                    "-",
                    "DATE_TAKEN",
                    "DATE_TAKEN",
                    "-",
                    "PLACE"
                ],
            ),
            (
                "type:photo taken:2026-08 place:\"New York City\"".into(),
                "cats".into(),
                vec![]
            )
        );
        assert_eq!(
            read(
                "photos near new york state",
                &["TYPE", "-", "NEAR", "NEAR", "NEAR"]
            )
            .0,
            "type:photo near:40.7128,-74.0060,25km"
        );
        assert_eq!(
            read(
                "shot on my pixel by alice",
                &["-", "-", "CAMERA", "CAMERA", "-", "PERSON"]
            )
            .0,
            "camera:pixel by:alice"
        );
        assert_eq!(
            read(
                "videos longer than 10 minutes",
                &["TYPE", "MEASURE", "MEASURE", "MEASURE", "MEASURE"]
            )
            .0,
            "type:video length:>10min"
        );
        assert_eq!(
            read(
                "newest pdfs not from 2020",
                &["SORT", "TYPE", "NEG", "-", "DATE_TAKEN"]
            )
            .0,
            "type:pdf -taken:2020 sort:newest"
        );
    }

    #[test]
    fn what_doesnt_resolve_or_isnt_sure_stays_text() {
        assert_eq!(
            read("photos from atlantis", &["TYPE", "-", "PLACE"]),
            ("type:photo".into(), "atlantis".into(), vec![])
        );
        let p = from_labels(
            &labelled("photos from nyc", &["TYPE", "-", "PLACE"], 0.3),
            &vocab(),
            NOW,
            0,
            0.5,
        );
        assert_eq!(
            (p.filter.to_string(), p.text),
            ("".into(), "photos nyc".into())
        );
    }

    #[test]
    fn typed_terms_are_read_whatever_their_labels() {
        assert_eq!(
            read("type:photo place:PT cats", &["-", "-", "TEXT"]),
            ("type:photo place:PT".into(), "cats".into(), vec![])
        );
        assert_eq!(
            read("shots from nyc", &["TYPE", "-", "PLACE"]).0,
            "type:photo place:\"New York City\""
        );
    }

    #[test]
    fn a_date_cut_in_two_reads_as_one() {
        assert_eq!(
            read("thanksgiving 2024", &["DATE_TAKEN", "DATE_TAKEN"]).0,
            "taken:2024-11-28..2024-12-01"
        );
        let mut words = labelled(
            "photos thanksgiving 2024",
            &["TYPE", "DATE_TAKEN", "DATE_TAKEN"],
            0.9,
        );
        // Both begin a span.
        words[2].label = LABELS.iter().position(|l| *l == "B-DATE_TAKEN").unwrap();
        let p = from_labels(&words, &vocab(), NOW, 0, 0.5);
        assert_eq!(
            p.filter.to_string(),
            "type:photo taken:2024-11-28..2024-12-01"
        );
    }

    #[test]
    fn a_common_word_is_a_place_only_after_a_cue() {
        let mut v = vocab();
        v.add_meta(&Meta {
            places: vec![Place {
                town: None,
                region: Some("Georgia".into()),
                region_local: None,
                country: Some("United States".into()),
                code: Some("US".into()),
            }],
            ..Meta::default()
        });
        let p = |q: &str, l: &[&str]| {
            from_labels(&labelled(q, l, 0.9), &v, NOW, 0, 0.5)
                .filter
                .to_string()
        };
        assert_eq!(p("georgia", &["PLACE"]), "");
        assert_eq!(
            p("photos from georgia", &["TYPE", "-", "PLACE"]),
            "type:photo place:Georgia"
        );
    }

    #[test]
    fn text_after_without_is_kept_out_of_the_search() {
        assert_eq!(
            read("pictures without cats", &["TYPE", "NEG", "TEXT"]),
            ("type:photo".into(), "".into(), vec!["cats".to_string()])
        );
    }

    #[test]
    fn words_line_up_with_their_first_tokens() {
        // "query: photos from nyc": query, :, photos, from, ny, c.
        let starts = [false, true, false, true, true, true, false, false];
        let row = |l: usize| {
            let mut r = vec![0.0f32; LABELS.len()];
            r[l] = 0.9;
            r
        };
        let o = 0;
        let ty = LABELS.iter().position(|l| *l == "B-TYPE").unwrap();
        let pl = LABELS.iter().position(|l| *l == "B-PLACE").unwrap();
        let scores = vec![
            row(o),
            row(o),
            row(o),
            row(ty),
            row(o),
            row(pl),
            row(o),
            row(o),
        ];
        let words = words_from_tokens("photos from nyc", &starts, &scores).unwrap();
        let got: Vec<(&str, usize)> = words.iter().map(|w| (w.word.as_str(), w.label)).collect();
        assert_eq!(got, [("photos", ty), ("from", o), ("nyc", pl)]);
        assert!(words_from_tokens("photos", &starts, &scores).is_none());
    }
}
