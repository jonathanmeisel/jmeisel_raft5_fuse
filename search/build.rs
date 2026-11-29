//! Writes the search models' constants (`vector`, `view`) and the ranking's
//! (`rank`, `bm25`) from
//! `data/models.json`, the one place a model is pinned: a model of the
//! same kind is changed there, not here.

use std::fmt::Write;

fn main() {
    let path = "data/models.json";
    println!("cargo::rerun-if-changed={path}");
    let text = std::fs::read_to_string(path).expect("data/models.json");
    let json: serde_json::Value = serde_json::from_str(&text).expect("models.json reads");
    let model = |key: &str| &json["models"][key];
    let mut out = String::new();
    for (key, prefix) in [("text", "TEXT"), ("clip", "CLIP")] {
        let m = model(key);
        let name = m["name"].as_str().expect("a model's name");
        let dims = m["dims"].as_u64().expect("a model's dims");
        let list = |field: &str| -> String {
            let items: Vec<String> = m[field]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|v| format!("{:?}", v.as_str().expect("a name")))
                        .collect()
                })
                .unwrap_or_default();
            format!("&[{}]", items.join(", "))
        };
        let num = |field: &str| -> f64 {
            m["search"][field]
                .as_f64()
                .unwrap_or_else(|| panic!("{key}'s search.{field}"))
        };
        writeln!(out, "pub const {prefix}_MODEL: &str = {name:?};").unwrap();
        writeln!(out, "pub const {prefix}_DIMS: usize = {dims};").unwrap();
        writeln!(
            out,
            "pub const {prefix}_REPLACES: &[&str] = {};",
            list("replaces")
        )
        .unwrap();
        writeln!(
            out,
            "pub const {prefix}_FLOOR: f32 = {:?};",
            num("floor") as f32
        )
        .unwrap();
        writeln!(
            out,
            "pub const {prefix}_MARGIN: f32 = {:?};",
            num("margin") as f32
        )
        .unwrap();
        writeln!(out, "pub const {prefix}_Z: f32 = {:?};", num("z") as f32).unwrap();
    }
    // The query labeller (models.text.labeller): whether clients use it,
    // and how sure it must be of a span for the span to filter.
    let labeller = &model("text")["labeller"];
    let enabled = labeller["enabled"].as_bool().unwrap_or(false);
    let sure = labeller["minConfidence"].as_f64().unwrap_or(1.0);
    writeln!(out, "pub const TEXT_LABELLER: bool = {enabled};").unwrap();
    writeln!(
        out,
        "pub const TEXT_LABELLER_MIN_CONFIDENCE: f32 = {:?};",
        sure as f32
    )
    .unwrap();
    let words = model("text")["search"]["minWords"]
        .as_u64()
        .expect("text's search.minWords");
    writeln!(out, "pub const TEXT_MIN_WORDS: u32 = {words};").unwrap();
    // How close a query word must be to a type for search to suggest it
    // (query::suggest), and how much closer than to the next type.
    for (name, field) in [("SUGGEST_MIN", "suggestMin"), ("SUGGEST_GAP", "suggestGap")] {
        let n = model("text")["search"][field]
            .as_f64()
            .unwrap_or_else(|| panic!("text's search.{field}"));
        writeln!(out, "pub const {name}: f32 = {:?};", n as f32).unwrap();
    }
    let ranking = &json["ranking"];
    let f = |path: &[&str]| -> f64 {
        let mut v = ranking;
        for p in path {
            v = &v[*p];
        }
        v.as_f64()
            .unwrap_or_else(|| panic!("ranking.{}", path.join(".")))
    };
    for (name, path) in [
        ("WEIGHT_PATH", &["weights", "path"][..]),
        ("WEIGHT_KEYWORD", &["weights", "keyword"]),
        ("WEIGHT_MEANING", &["weights", "meaning"]),
        ("WEIGHT_PHOTO", &["weights", "photo"]),
        ("BONUS", &["bonus"]),
        ("KEEP", &["keep"]),
        ("MIN_COVERAGE", &["minCoverage"]),
        ("KEYWORD_MARGIN", &["keywordMargin"]),
        ("COVERAGE_POWER", &["coveragePower"]),
        ("Z_LOW_MEANING", &["zLowMeaning"]),
        ("Z_SPAN_MEANING", &["zSpanMeaning"]),
        ("Z_LOW_PHOTO", &["zLowPhoto"]),
        ("Z_SPAN_PHOTO", &["zSpanPhoto"]),
    ] {
        writeln!(out, "pub const RANKING_{name}: f32 = {:?};", f(path) as f32).unwrap();
    }
    writeln!(
        out,
        "pub const RANKING_COMMON_SHARE: f64 = {:?};",
        f(&["commonShare"])
    )
    .unwrap();
    writeln!(
        out,
        "pub const RANKING_COMMON_MIN_FILES: u64 = {};",
        f(&["commonMinFiles"]) as u64
    )
    .unwrap();
    let dest = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("models.rs");
    std::fs::write(dest, out).unwrap();
}
