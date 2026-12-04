//! Compiled regexes can take up large amounts of memory. To reduce the overall memory footprint of
//! the [`crate::Engine`], infrequently used regexes can be discarded. The [`RegexManager`] is
//! responsible for managing the storage of regexes used by filters.

use crate::filters::network::{NetworkFilterMask, NetworkFilterMaskHelper};
use crate::utils::Hash;

use regex::{
    bytes::Regex as BytesRegex, bytes::RegexBuilder as BytesRegexBuilder,
    bytes::RegexSet as BytesRegexSet, bytes::RegexSetBuilder as BytesRegexSetBuilder,
};

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
use mock_instant::thread_local::Instant;
#[cfg(not(test))]
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
pub struct Instant;
#[cfg(target_arch = "wasm32")]
impl Instant {
    pub fn now() -> Self {
        Self
    }
}

/// `*const NetworkFilter` could technically leak across threads through `RegexDebugEntry::id`, but
/// it's disguised as a unique identifier and not intended to be dereferenced.
unsafe impl Send for RegexManager {}

const DEFAULT_CLEAN_UP_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_DISCARD_UNUSED_TIME: Duration = Duration::from_secs(180);

/// Reports [`RegexManager`] metrics that may be useful for creating an optimized
/// [`RegexManagerDiscardPolicy`].
#[cfg(feature = "debug-info")]
pub struct RegexDebugInfo {
    /// Information about each regex contained in the [`RegexManager`].
    pub regex_data: Vec<RegexDebugEntry>,
    /// Total count of compiled regexes.
    pub compiled_regex_count: usize,
    /// Extended regex matches that reached a runtime limit.
    pub extended_runtime_errors: usize,
}

/// Describes metrics about a single regex from the [`RegexManager`].
#[cfg(feature = "debug-info")]
pub struct RegexDebugEntry {
    /// Id for this particular regex, which is constant and unique for its lifetime.
    ///
    /// Note that there are no guarantees about a particular id's constancy or uniqueness beyond
    /// the lifetime of a corresponding regex.
    pub id: u64,
    /// A string representation of this regex, if available. It may be `None` if the regex has been
    /// cleaned up to conserve memory.
    pub regex: Option<String>,
    /// When this regex was last used.
    pub last_used: Instant,
    /// How many times this regex has been used.
    pub usage_count: usize,
}

#[derive(Debug, Clone)]
pub enum CompiledRegex {
    Compiled(BytesRegex),
    CompiledSet(BytesRegexSet),
    Extended(fancy_regex::Regex),
    Alternatives(Vec<CompiledRegex>),
    MatchAll,
    RegexParsingError(regex::Error),
}

impl CompiledRegex {
    fn is_match(&self, pattern: &str, extended_runtime_errors: &mut usize) -> bool {
        match &self {
            CompiledRegex::MatchAll => true, // simple case for matching everything, e.g. for empty filter
            CompiledRegex::RegexParsingError(_e) => false, // no match if regex didn't even compile
            CompiledRegex::Compiled(r) => r.is_match(pattern.as_bytes()),
            CompiledRegex::CompiledSet(r) => {
                // let matches: Vec<_> = r.matches(pattern).into_iter().collect();
                // println!("Matching {} against RegexSet: {:?}", pattern, matches);
                r.is_match(pattern.as_bytes())
            }
            CompiledRegex::Extended(r) => match r.is_match(pattern) {
                Ok(matched) => matched,
                Err(_) => {
                    *extended_runtime_errors = extended_runtime_errors.saturating_add(1);
                    false
                }
            },
            CompiledRegex::Alternatives(regexes) => regexes
                .iter()
                .any(|regex| regex.is_match(pattern, extended_runtime_errors)),
        }
    }
}

impl fmt::Display for CompiledRegex {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match &self {
            CompiledRegex::MatchAll => write!(f, ".*"), // simple case for matching everything, e.g. for empty filter
            CompiledRegex::RegexParsingError(_e) => write!(f, "ERROR"), // no match if regex didn't even compile
            CompiledRegex::Compiled(r) => write!(f, "{}", r.as_str()),
            CompiledRegex::CompiledSet(r) => write!(f, "{}", r.patterns().join(" | ")),
            CompiledRegex::Extended(r) => write!(f, "{}", r.as_str()),
            CompiledRegex::Alternatives(regexes) => {
                for (index, regex) in regexes.iter().enumerate() {
                    if index != 0 {
                        write!(f, " | ")?;
                    }
                    regex.fmt(f)?;
                }
                Ok(())
            }
        }
    }
}

struct RegexEntry {
    regex: Option<CompiledRegex>,
    last_used: Instant,
    usage_count: usize,
}

/// Used for customization of regex discarding behavior in the [`RegexManager`].
pub struct RegexManagerDiscardPolicy {
    /// The [`RegexManager`] will check for and cleanup unused filters on this interval.
    pub cleanup_interval: Duration,
    /// The [`RegexManager`] will discard a regex if it hasn't been used for this much time.
    pub discard_unused_time: Duration,
}

impl Default for RegexManagerDiscardPolicy {
    fn default() -> Self {
        Self {
            cleanup_interval: DEFAULT_CLEAN_UP_INTERVAL,
            discard_unused_time: DEFAULT_DISCARD_UNUSED_TIME,
        }
    }
}

type RandomState = std::hash::BuildHasherDefault<seahash::SeaHasher>;

/// A manager that creates and stores all regular expressions used by filters.
/// Rarely used entries are discarded to save memory.
///
/// The [`RegexManager`] is not thread safe, so any access to it must be synchronized externally.
pub struct RegexManager {
    map: HashMap<u64, RegexEntry, RandomState>,
    compiled_regex_count: usize,
    extended_runtime_errors: usize,
    now: Instant,
    #[cfg_attr(target_arch = "wasm32", allow(unused))]
    last_cleanup: Instant,
    discard_policy: RegexManagerDiscardPolicy,
}

impl Default for RegexManager {
    fn default() -> Self {
        Self {
            map: Default::default(),
            compiled_regex_count: 0,
            extended_runtime_errors: 0,
            now: Instant::now(),
            last_cleanup: Instant::now(),
            discard_policy: Default::default(),
        }
    }
}

fn make_regexp<'a, FiltersIter>(mask: NetworkFilterMask, filters: FiltersIter) -> CompiledRegex
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    compile_regex(
        filters,
        mask.is_right_anchor(),
        mask.is_left_anchor(),
        mask.is_complete_regex(),
        mask.is_complete_regex() && !mask.match_case(),
        false,
    )
}

fn normalize_ecmascript_identity_escapes(pattern: &str) -> Option<String> {
    let mut normalized = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    let mut class_depth = 0usize;
    while let Some(ch) = chars.next() {
        match ch {
            '[' => class_depth += 1,
            ']' if class_depth > 0 => class_depth -= 1,
            '\\' => {
                if let Some(escaped) = chars.next() {
                    // The same escape letters are preserved inside and outside classes.
                    if !escaped.is_ascii_alphabetic()
                        || "dDwWsSbBnrtfvxucpPkAzZGQE".contains(escaped)
                    {
                        normalized.push(ch);
                    }
                    normalized.push(escaped);
                    continue;
                }
            }
            _ => {}
        }
        normalized.push(ch);
    }
    (normalized != pattern).then_some(normalized)
}

/// Compiles a filter pattern to a regex. This is only performed *lazily* for
/// filters containing at least a * or ^ symbol. Because Regexes are expansive,
/// we try to convert some patterns to plain filters.
pub(crate) fn compile_regex<'a, I>(
    filters: I,
    is_right_anchor: bool,
    is_left_anchor: bool,
    is_complete_regex: bool,
    case_insensitive: bool,
    unicode: bool,
) -> CompiledRegex
where
    I: Iterator<Item = &'a str> + ExactSizeIterator,
{
    let mut escaped_patterns = Vec::with_capacity(filters.len());
    for filter_str in filters {
        // If any filter is empty, the entire set matches anything
        if filter_str.is_empty() {
            return CompiledRegex::MatchAll;
        }
        if is_complete_regex {
            // unescape unrecognised escaping sequences, otherwise a normal regex
            let unescaped = filter_str[1..filter_str.len() - 1]
                .replace("\\/", "/")
                .replace("\\:", ":");

            escaped_patterns.push(unescaped);
        } else {
            let mut pattern = String::with_capacity(filter_str.len() + 2);
            if is_left_anchor {
                pattern.push('^');
            }
            for (index, ch) in filter_str.char_indices() {
                match ch {
                    '*' => pattern.push_str(".*"),
                    '^' if index + 1 == filter_str.len() => {
                        pattern.push_str(r"(?:[^\w\d\._%-]|$)");
                    }
                    '^' => pattern.push_str(r"[^\w\d\._%-]"),
                    literal => {
                        if matches!(
                            literal,
                            '\\' | '|' | '.' | '$' | '+' | '?' | '{' | '}' | '(' | ')' | '[' | ']'
                        ) {
                            pattern.push('\\');
                        }
                        pattern.push(literal);
                    }
                }
            }
            if is_right_anchor {
                pattern.push('$');
            }
            escaped_patterns.push(pattern);
        }
    }

    let compile_one = |pattern: &str| {
        BytesRegexBuilder::new(pattern)
            .unicode(unicode)
            .case_insensitive(case_insensitive)
            .build()
    };
    let compile_extended = |pattern: &str| {
        fancy_regex::RegexBuilder::new(pattern)
            .unicode_mode(unicode)
            .bytes_mode(if unicode {
                fancy_regex::BytesMode::Unicode
            } else {
                fancy_regex::BytesMode::Ascii
            })
            .case_insensitive(case_insensitive)
            .backtrack_limit(100_000)
            .delegate_size_limit(16 << 20)
            .max_prog_size(1_000_000)
            .build()
            .map(CompiledRegex::Extended)
    };
    let compile_fallback = |pattern: &str| {
        if !is_complete_regex {
            return None;
        }
        match compile_extended(pattern) {
            Ok(regex) => Some(regex),
            Err(fancy_regex::Error::ParseError(..)) if !unicode => {
                let normalized = normalize_ecmascript_identity_escapes(pattern)?;
                match compile_one(&normalized) {
                    Ok(regex) => Some(CompiledRegex::Compiled(regex)),
                    Err(regex::Error::Syntax(_)) => compile_extended(&normalized).ok(),
                    Err(_) => None,
                }
            }
            Err(_) => None,
        }
    };
    match escaped_patterns.as_slice() {
        [] => CompiledRegex::MatchAll,
        [pattern] => match compile_one(pattern) {
            Ok(regex) => CompiledRegex::Compiled(regex),
            Err(error @ regex::Error::Syntax(_)) => {
                compile_fallback(pattern).unwrap_or(CompiledRegex::RegexParsingError(error))
            }
            Err(error) => CompiledRegex::RegexParsingError(error),
        },
        patterns => {
            let original_error = match BytesRegexSetBuilder::new(patterns)
                .unicode(unicode)
                .case_insensitive(case_insensitive)
                .build()
            {
                Ok(regexes) => return CompiledRegex::CompiledSet(regexes),
                Err(error) => error,
            };

            // Keep the fast set when one unsupported expression poisons its group.
            let mut linear = Vec::new();
            let mut fallbacks = Vec::new();
            for pattern in patterns {
                match compile_one(pattern) {
                    Ok(regex) => linear.push(regex),
                    Err(regex::Error::Syntax(_)) => fallbacks.extend(compile_fallback(pattern)),
                    Err(_) => {}
                }
            }
            let mut alternatives = Vec::new();
            if linear.len() > 1
                && let Ok(set) = BytesRegexSetBuilder::new(linear.iter().map(BytesRegex::as_str))
                    .unicode(unicode)
                    .case_insensitive(case_insensitive)
                    .build()
            {
                alternatives.push(CompiledRegex::CompiledSet(set));
            } else {
                alternatives.extend(linear.into_iter().map(CompiledRegex::Compiled));
            }
            alternatives.extend(fallbacks);
            if alternatives.is_empty() {
                CompiledRegex::RegexParsingError(original_error)
            } else {
                CompiledRegex::Alternatives(alternatives)
            }
        }
    }
}

/// Compiled hostname predicates shared by a single loaded policy.
#[derive(Default)]
pub struct HostnameRegexes {
    linear: Option<(BytesRegexSet, Vec<Hash>)>,
    other: Vec<(Hash, CompiledRegex)>,
}

impl HostnameRegexes {
    pub fn new<'a>(
        expressions: impl Iterator<Item = (Hash, &'a str)>,
    ) -> Result<Self, regex::Error> {
        let mut linear = Vec::new();
        let mut other = Vec::new();
        for (key, expression) in expressions {
            if expression.len() < 2 || !expression.starts_with('/') || !expression.ends_with('/') {
                return Err(regex::Error::Syntax(
                    "expected a slash-delimited hostname regex".into(),
                ));
            }
            match compile_regex(
                std::iter::once(expression),
                false,
                false,
                true,
                false,
                false,
            ) {
                CompiledRegex::Compiled(rule) => linear.push((key, rule)),
                CompiledRegex::RegexParsingError(error) => return Err(error),
                rule => other.push((key, rule)),
            }
        }
        if linear.is_empty() {
            return Ok(Self {
                linear: None,
                other,
            });
        }
        let patterns = linear.iter().map(|(_, rule)| rule.as_str());
        match BytesRegexSetBuilder::new(patterns).unicode(false).build() {
            Ok(set) => Ok(Self {
                linear: Some((set, linear.into_iter().map(|(key, _)| key).collect())),
                other,
            }),
            Err(_) => {
                other.extend(
                    linear
                        .into_iter()
                        .map(|(key, rule)| (key, CompiledRegex::Compiled(rule))),
                );
                Ok(Self {
                    linear: None,
                    other,
                })
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.linear.is_none() && self.other.is_empty()
    }

    /// Returns no result when a bounded extended match cannot be decided.
    pub fn matching_keys(&self, hostname: &str) -> Option<Vec<Hash>> {
        let mut matches = Vec::new();
        if let Some((linear, keys)) = &self.linear {
            matches.extend(
                linear
                    .matches(hostname.as_bytes())
                    .into_iter()
                    .map(|i| keys[i]),
            );
        }
        let mut errors = 0;
        for (key, rule) in &self.other {
            if rule.is_match(hostname, &mut errors) {
                matches.push(*key);
            }
        }
        (errors == 0).then_some(matches)
    }
}

fn normalize_parameter_regex(regex: &str) -> (String, bool) {
    let mut result = String::with_capacity(regex.len());
    let mut chars = regex.chars();
    let mut in_class = false;
    let mut unicode = false;
    while let Some(character) = chars.next() {
        match character {
            '\\' => match chars.next() {
                Some(',') => result.push(','),
                Some(escaped) => {
                    result.push('\\');
                    result.push(escaped);
                }
                None => result.push('\\'),
            },
            '.' if !in_class => {
                result.push_str(r"[^\r\n\u{2028}\u{2029}]");
                unicode = true;
            }
            _ => {
                in_class = match character {
                    '[' => true,
                    ']' => false,
                    _ => in_class,
                };
                result.push(character);
            }
        }
    }
    (result, unicode)
}

impl RegexManager {
    pub(crate) fn extended_runtime_errors(&self) -> usize {
        self.extended_runtime_errors
    }

    /// Check whether or not a regex network filter matches a certain URL pattern, using the
    /// [`RegexManager`]'s managed regex storage.
    pub fn matches<'a, FiltersIter>(
        &mut self,
        mask: NetworkFilterMask,
        filters: FiltersIter,
        key: u64,
        pattern: &str,
    ) -> bool
    where
        FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
    {
        if !mask.is_regex() && !mask.is_complete_regex() {
            return true;
        }
        let (regex, errors) = self.match_cached(key, || make_regexp(mask, filters));
        regex.is_match(pattern, errors)
    }

    pub(crate) fn matches_parameter(
        &mut self,
        flatbuffer_offset: u64,
        regex: &str,
        insensitive: bool,
        pair: &str,
    ) -> Option<bool> {
        // FlatBuffers use 32-bit offsets. Separate the parameter expression from the URL selector.
        let key = flatbuffer_offset | (1 << 63);
        let (regex, errors) = self.match_cached(key, || {
            let (expression, unicode) = normalize_parameter_regex(regex);
            compile_regex(
                std::iter::once(expression.as_str()),
                false,
                false,
                true,
                insensitive,
                unicode,
            )
        });
        if matches!(regex, CompiledRegex::RegexParsingError(_)) {
            return None;
        }
        let before = *errors;
        let matched = regex.is_match(pair, errors);
        (before == *errors).then_some(matched)
    }

    fn match_cached(
        &mut self,
        key: u64,
        compile: impl FnOnce() -> CompiledRegex,
    ) -> (&CompiledRegex, &mut usize) {
        let entry = self.map.entry(key).or_insert_with(|| RegexEntry {
            regex: None,
            last_used: self.now,
            usage_count: 0,
        });
        entry.usage_count += 1;
        entry.last_used = self.now;
        let regex = entry.regex.get_or_insert_with(|| {
            self.compiled_regex_count += 1;
            compile()
        });
        (regex, &mut self.extended_runtime_errors)
    }

    /// The [`RegexManager`] is just a struct and doesn't manage any worker threads, so this method
    /// must be called periodically to ensure that it can track usage patterns of regexes over
    /// time. This method will handle periodically discarding filters if necessary.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn update_time(&mut self) {
        self.now = Instant::now();
        if !self.discard_policy.cleanup_interval.is_zero()
            && self.now - self.last_cleanup >= self.discard_policy.cleanup_interval
        {
            self.last_cleanup = self.now;
            self.cleanup();
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn cleanup(&mut self) {
        let now = self.now;
        for v in self.map.values_mut() {
            if now - v.last_used >= self.discard_policy.discard_unused_time {
                // Discard the regex to save memory.
                v.regex = None;
            }
        }
    }

    /// Customize the discard behavior of this [`RegexManager`].
    pub fn set_discard_policy(&mut self, new_discard_policy: RegexManagerDiscardPolicy) {
        self.discard_policy = new_discard_policy;
    }

    /// Discard one regex, identified by its id from a [`RegexDebugEntry`].
    #[cfg(feature = "debug-info")]
    pub fn discard_regex(&mut self, regex_id: u64) {
        self.map
            .iter_mut()
            .filter(|(k, _)| { **k } == regex_id)
            .for_each(|(_, v)| {
                v.regex = None;
            });
    }

    #[cfg(feature = "debug-info")]
    pub(crate) fn get_debug_regex_data(&self) -> Vec<RegexDebugEntry> {
        use itertools::Itertools;
        self.map
            .iter()
            .map(|(k, e)| RegexDebugEntry {
                id: { *k },
                regex: e.regex.as_ref().map(|x| x.to_string()),
                last_used: e.last_used,
                usage_count: e.usage_count,
            })
            .collect_vec()
    }

    #[cfg(feature = "debug-info")]
    pub(crate) fn get_compiled_regex_count(&self) -> usize {
        self.compiled_regex_count
    }

    /// Collect metrics that may be useful for creating an optimized [`RegexManagerDiscardPolicy`].
    #[cfg(feature = "debug-info")]
    pub fn get_debug_info(&self) -> RegexDebugInfo {
        RegexDebugInfo {
            regex_data: self.get_debug_regex_data(),
            compiled_regex_count: self.get_compiled_regex_count(),
            extended_runtime_errors: self.extended_runtime_errors,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/regex_manager.rs"]
mod unit_tests;

#[cfg(test)]
#[test]
fn complete_regex_supports_ecmascript_identity_escapes() {
    let stock = compile_regex(
        std::iter::once(r"/^.*://w{3}\.(tu|d\ig\i)\.n\o/(\d|[a-zA-Z_-]){130,}$/"),
        false,
        false,
        true,
        true,
        false,
    );
    let suffix = "a1_-".repeat(33);
    for (host, matched) in [("digi.no", true), ("tu.no", true), ("digiXno", false)] {
        let url = format!("https://www.{host}/{suffix}");
        assert_eq!(stock.is_match(&url, &mut 0), matched, "{url}");
    }

    let class = compile_regex(
        std::iter::once(r"/^([\i\o]+)\.\w+\d\\$/"),
        false,
        false,
        true,
        false,
        false,
    );
    assert!(class.is_match(r"io.word1\", &mut 0));
    assert!(!class.is_match(r"ix.word1\", &mut 0));
}
