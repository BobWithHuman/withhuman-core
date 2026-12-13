//! The `[의도] ...` (`[Intent] ...` in English) line the Collector asks the model to open every reply with: the user intent
//! it inferred from the prompt and the session. The Collector hides the line on screen and
//! records it as the prompt's Intent node, apart from the message.

/// What opens the line, in each of the engine's languages. Both are read whichever the engine
/// asks in: a session may outlive a change of language.
pub const MARKERS: [&str; 2] = ["[의도]", "[Intent]"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentLine<'a> {
    /// The stated intent, without the marker.
    pub intent: &'a str,
    /// Everything after the intent line and its line ending.
    pub rest: &'a str,
}

/// Splits a leading `[의도] ...` line off `text`. The marker may be bold and followed by a colon.
pub fn split_intent(text: &str) -> Option<IntentLine<'_>> {
    let newline = text.find('\n');
    let line = &text[..newline.unwrap_or(text.len())];
    let line = line.trim_end_matches('\r').trim();
    let intent = line.strip_prefix("**").unwrap_or(line);
    let intent = MARKERS
        .iter()
        .find_map(|marker| intent.strip_prefix(marker))?
        .trim_start_matches("**")
        .trim_start()
        .trim_start_matches([':', '：'])
        .trim_end_matches("**")
        .trim();
    (!intent.is_empty()).then(|| IntentLine {
        intent,
        rest: newline.map_or("", |newline| &text[newline + 1..]),
    })
}
