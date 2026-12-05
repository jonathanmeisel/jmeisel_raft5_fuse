//! Whether text reads as language to the text model. Text that doesn't
//! (codes, keys, hashes, what OCR makes of a texture) gets a vector near
//! the middle of the model's space, which is a little near every query:
//! such a file comes up for searches it has nothing to do with. The
//! indexer embeds only text that passes; every word still goes to the
//! keyword index.
//!
//! The check reads the text with the model's own tokenizer:
//!
//! - **Pieces per word.** The tokenizer knows words of many languages as
//!   one or two pieces. A code or key breaks into many.
//! - **Words of letters.** The share of words that are mostly letters.
//! - **Whole words.** The share of words (without the punctuation around
//!   them) that are one piece. Random letters and misread text have few.
//! - **Scripts without spaces** (CJK, Thai and the like), and Korean, whose
//!   words take endings: their words aren't split by spaces, so only the
//!   letters count.
//!
//! Numbers, times and dates (a calendar's days, a clock) aren't read: they
//! say nothing either way. Words in capitals are read in lower case: the
//! tokenizer knows few of them, so headings and signs ("RESPLENDENT
//! QUETZAL") would read as codes.
//!
//! The limits come from raft5fs-eval's `language_check` example:
//!
//! - Prose keeps 99.4% of the test corpus's chunks (English, Spanish,
//!   German), and 92% of its 3-8 word lines.
//! - Prose lets no recovery codes, hashes, base64 or UUIDs through, 0.5%
//!   of made-up OCR noise, and 1% of badly misread text.
//! - Text read from pictures is judged as a whole, after the lines the OCR
//!   model isn't sure of are left out (raft5fs-indexer's `ocr`): of 38
//!   screenshots, 24 pass; of 31 pictures without text where OCR read
//!   something, none.
//! - Code keeps nearly every chunk of source files, and still lets no
//!   codes, hashes, base64 or UUIDs through.

use crate::Tokenizer;

/// The most pieces per word that prose has.
const PROSE_PIECES_PER_WORD: f64 = 2.6;
/// The fewest words of letters, as a share, that prose has.
const PROSE_LETTERS: f64 = 0.6;
/// The fewest whole words, as a share, that prose has.
const PROSE_WHOLE: f64 = 0.3;
/// Code's limits: its names run together ("readdir_with_attrs"), and
/// much of it is symbols.
const CODE_PIECES_PER_WORD: f64 = 4.0;
const CODE_LETTERS: f64 = 0.5;
/// The share of letters in scripts without spaces above which only the
/// letters count.
const UNSPACED: f64 = 0.3;

/// What sort of text to expect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    Prose,
    /// Source code and its kin: names run together, and symbols.
    Code,
}

/// How `text` reads to a tokenizer (see the top of this module).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Reading {
    pub pieces_per_word: f64,
    pub letters: f64,
    pub whole: f64,
    pub unspaced: f64,
}

impl Reading {
    pub fn of(tok: &Tokenizer, text: &str) -> Self {
        let text = &words_read(text);
        // Without the start and end tokens.
        let pieces = tok.encode(text, usize::MAX);
        let pieces = &pieces[1.min(pieces.len())..pieces.len().saturating_sub(1)];
        let starts = pieces.iter().filter(|&&id| tok.starts_word(id)).count();
        let words: Vec<&str> = text.split_whitespace().collect();
        let share = |n: usize| n as f64 / words.len().max(1) as f64;
        let lettered = words
            .iter()
            .filter(|w| {
                let letters = w.chars().filter(|c| c.is_alphabetic()).count();
                letters * 2 > w.chars().count()
            })
            .count();
        let whole = words
            .iter()
            .filter(|w| {
                let bare = w.trim_matches(|c: char| !c.is_alphanumeric());
                // One piece, between the start and end tokens.
                !bare.is_empty() && tok.encode(bare, usize::MAX).len() == 3
            })
            .count();
        let (letters, unspaced) = text
            .chars()
            .filter(|c| c.is_alphabetic())
            .fold((0usize, 0usize), |(n, u), c| {
                (n + 1, u + usize::from(unspaced_script(c)))
            });
        Self {
            pieces_per_word: pieces.len() as f64 / starts.max(1) as f64,
            letters: share(lettered),
            whole: share(whole),
            unspaced: unspaced as f64 / letters.max(1) as f64,
        }
    }

    /// Whether it reads as language of the sort `expect` says.
    pub fn passes(&self, expect: Expect) -> bool {
        match expect {
            Expect::Prose => {
                self.letters >= PROSE_LETTERS
                    && (self.unspaced >= UNSPACED
                        || (self.pieces_per_word <= PROSE_PIECES_PER_WORD
                            && self.whole >= PROSE_WHOLE))
            }
            Expect::Code => {
                self.letters >= CODE_LETTERS
                    && (self.unspaced >= UNSPACED || self.pieces_per_word <= CODE_PIECES_PER_WORD)
            }
        }
    }
}

/// Whether `text` reads as language to `tok` (see the top of this module).
pub fn reads_as_language(tok: &Tokenizer, text: &str, expect: Expect) -> bool {
    Reading::of(tok, text).passes(expect)
}

/// The words of `text` that are read: not numbers, times or dates (digits
/// without letters), which say nothing either way; the ones in capitals
/// (two or more) in lower case.
fn words_read(text: &str) -> String {
    let words: Vec<String> = text
        .split_whitespace()
        .filter(|w| w.chars().any(char::is_alphabetic) || !w.chars().any(|c| c.is_numeric()))
        .map(|w| {
            let capitals = w.chars().filter(|c| c.is_uppercase()).count();
            if capitals >= 2 && !w.chars().any(char::is_lowercase) {
                w.to_lowercase()
            } else {
                w.to_string()
            }
        })
        .collect();
    words.join(" ")
}

/// Letters of scripts written without spaces between words (Han, kana,
/// Thai, Lao, Khmer, Myanmar), and Hangul, whose words take endings.
fn unspaced_script(c: char) -> bool {
    matches!(c as u32,
        0x0E00..=0x0EFF      // Thai, Lao
        | 0x1000..=0x109F    // Myanmar
        | 0x1100..=0x11FF    // Hangul jamo
        | 0x1780..=0x17FF    // Khmer
        | 0x3040..=0x30FF    // Hiragana, Katakana
        | 0x3400..=0x4DBF    // Han
        | 0x4E00..=0x9FFF
        | 0xAC00..=0xD7AF    // Hangul
        | 0xF900..=0xFAFF
        | 0x20000..=0x2FFFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(pieces_per_word: f64, letters: f64, whole: f64, unspaced: f64) -> Reading {
        Reading {
            pieces_per_word,
            letters,
            whole,
            unspaced,
        }
    }

    #[test]
    fn prose_needs_known_words_of_letters() {
        assert!(reading(1.5, 0.95, 0.7, 0.0).passes(Expect::Prose));
        // A code or key: many pieces a word.
        assert!(!reading(8.0, 0.9, 0.0, 0.0).passes(Expect::Prose));
        // OCR noise: few words of letters.
        assert!(!reading(2.3, 0.4, 0.3, 0.0).passes(Expect::Prose));
        // Random letters: few whole words.
        assert!(!reading(2.5, 1.0, 0.1, 0.0).passes(Expect::Prose));
        // Chinese: one "word" of many pieces, all letters.
        assert!(reading(23.0, 1.0, 0.0, 1.0).passes(Expect::Prose));
    }

    #[test]
    fn code_is_allowed_its_names_and_symbols() {
        let source = reading(2.9, 0.75, 0.45, 0.0);
        assert!(!source.passes(Expect::Prose));
        assert!(source.passes(Expect::Code));
        assert!(!reading(20.0, 0.0, 0.0, 0.0).passes(Expect::Code), "UUIDs");
        assert!(!reading(8.0, 0.9, 0.0, 0.0).passes(Expect::Code), "codes");
    }

    #[test]
    fn words_without_letters_are_left_out_and_capitals_lowered() {
        assert_eq!(
            words_read("PLATE 83  RESPLENDENT Quetzal\n18:56 USB a I --"),
            "plate resplendent Quetzal usb a I --"
        );
        assert_eq!(words_read("123456 789012 18:56"), "");
    }

    #[test]
    fn scripts_without_spaces_are_known() {
        assert!(unspaced_script('東'));
        assert!(unspaced_script('の'));
        assert!(unspaced_script('서'));
        assert!(!unspaced_script('a'));
        assert!(!unspaced_script('Ж'));
    }
}
