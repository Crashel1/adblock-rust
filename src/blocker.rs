//! Holds [`Blocker`], which handles all network-based adblocking queries.

use serde::Serialize;
use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::DerefMut;
use std::sync::OnceLock;

use crate::filters::abstract_network::parameter_regex;
use crate::filters::fb_network_builder::NetworkFilterListId;
use crate::filters::filter_data_context::FilterDataContextRef;
use crate::filters::network::NetworkFilterMaskHelper;
use crate::network_filter_list::NetworkFilterList;
use crate::regex_manager::{RegexManager, RegexManagerDiscardPolicy};
use crate::request::Request;
use crate::resources::ResourceStorage;
use crate::sourcemap::FilterRuleDebugInfo;

/// Describes how a particular network request should be handled.
#[derive(Debug, Serialize, Default)]
pub struct BlockerResult {
    /// The matching backend exhausted its bound before confirming a verdict.
    pub regex_incomplete: bool,
    /// Represents any matched blocking rule.
    /// If you just need to check whether or not to block the request, use
    /// [BlockerResult::should_block].
    ///
    /// If `Some`, the request should be blocked, but this may be invalidated
    /// if an exception was also matched.
    ///
    /// If debugging was _not_ enabled (see [`crate::FilterSet::new`]), rule
    /// info will be limited.
    pub filter: Option<FilterRuleDebugInfo>,
    /// Represents any matched exception rule.
    /// If `Some`, this means that there was a match, but the request should
    /// _not_ be blocked.
    ///
    /// If debugging was _not_ enabled (see [`crate::FilterSet::new`]), rule
    /// info will be limited.
    pub exception: Option<FilterRuleDebugInfo>,
    /// Important is used to signal that a rule with the `important` option
    /// matched. An `important` match means that exceptions should not apply
    /// and no further checking is neccesary--the request should be blocked
    /// (empty body or cancelled).
    ///
    /// Brave Browser keeps multiple instances of [`Blocker`], so `important`
    /// here is used to correct behaviour between them: checking should stop
    /// instead of moving to the next instance iff an `important` rule matched.
    pub important: bool,
    /// Specifies what to load instead of the original request, rather than
    /// just blocking it outright. This can come from a filter with a `redirect`
    /// or `redirect-rule` option. If present, the field will contain the body
    /// of the redirect to be injected.
    ///
    /// Note that the presence of a redirect does _not_ imply that the request
    /// should be blocked. The `redirect-rule` option can produce a redirection
    /// that's only applied if another blocking filter matches a request.
    pub redirect: Option<String>,
    /// Numeric priority and selector of an important replacement that matches every source.
    #[serde(skip)]
    pub guaranteed_important_redirect: Option<(i32, String)>,
    /// `removeparam` may remove URL parameters. If the original request URL was
    /// modified at all, the new version will be here. This should be used
    /// as long as the request is not blocked.
    pub rewritten_url: Option<String>,
}

impl BlockerResult {
    /// Should the request be blocked?
    pub fn should_block(&self) -> bool {
        self.important || (self.filter.is_some() && self.exception.is_none())
    }
}

/// Splits a replacement selector into the resource name and numeric priority.
pub fn redirect_selector(token: &str) -> (&str, i32) {
    token
        .rsplit_once(':')
        .and_then(|(name, priority)| Some((name, priority.parse().ok()?)))
        .unwrap_or((token, 0))
}

// only check for tags in tagged and exception rule buckets,
// pass empty set for the rest
fn get_no_tags() -> &'static HashSet<String> {
    static NO_TAGS: OnceLock<HashSet<String>> = OnceLock::new();
    NO_TAGS.get_or_init(&HashSet::new)
}

fn decode_parameter_value(value: &str) -> Cow<'_, str> {
    if !value.contains('%') {
        return Cow::Borrowed(value);
    }
    // A malformed escape prevents decoding the entire value, as with decodeURIComponent.
    let bytes = value.as_bytes();
    if value.match_indices('%').any(|(index, _)| {
        !bytes
            .get(index + 1..index + 3)
            .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    }) {
        return Cow::Borrowed(value);
    }
    percent_encoding::percent_decode_str(value)
        .decode_utf8()
        .unwrap_or(Cow::Borrowed(value))
}

/// Stores network filters for efficient querying.
pub struct Blocker {
    // Enabled tags are not serialized - when deserializing, tags of the existing
    // instance (the one we are recreating lists into) are maintained
    pub(crate) tags_enabled: HashSet<String>,
    // Not serialized
    #[cfg(feature = "single-thread")]
    pub(crate) regex_manager: std::cell::RefCell<RegexManager>,
    #[cfg(not(feature = "single-thread"))]
    pub(crate) regex_manager: std::sync::Mutex<RegexManager>,

    pub(crate) filter_data_context: FilterDataContextRef,
}

#[cfg(feature = "single-thread")]
pub(crate) type RegexManagerRef<'a> = std::cell::RefMut<'a, RegexManager>;
#[cfg(not(feature = "single-thread"))]
pub(crate) type RegexManagerRef<'a> = std::sync::MutexGuard<'a, RegexManager>;

impl Blocker {
    /// Decide if a network request (usually from WebRequest API) should be
    /// blocked, redirected or allowed.
    pub fn check(&self, request: &Request, resources: &ResourceStorage) -> BlockerResult {
        self.check_parameterised(request, resources, false, false)
    }

    pub(crate) fn get_list(&self, id: NetworkFilterListId) -> NetworkFilterList<'_> {
        NetworkFilterList {
            list: self
                .filter_data_context
                .memory
                .root()
                .network_rules()
                .get(id as usize),
            filter_data_context: &self.filter_data_context,
        }
    }

    pub(crate) fn csp(&self) -> NetworkFilterList<'_> {
        self.get_list(NetworkFilterListId::Csp)
    }

    pub(crate) fn exceptions(&self) -> NetworkFilterList<'_> {
        self.get_list(NetworkFilterListId::Exceptions)
    }

    pub(crate) fn importants(&self) -> NetworkFilterList<'_> {
        self.get_list(NetworkFilterListId::Importants)
    }

    pub(crate) fn redirects(&self) -> NetworkFilterList<'_> {
        self.get_list(NetworkFilterListId::Redirects)
    }

    pub(crate) fn removeparam(&self) -> NetworkFilterList<'_> {
        self.get_list(NetworkFilterListId::RemoveParam)
    }

    pub(crate) fn filters(&self) -> NetworkFilterList<'_> {
        self.get_list(NetworkFilterListId::Filters)
    }

    pub(crate) fn generic_hide(&self) -> NetworkFilterList<'_> {
        self.get_list(NetworkFilterListId::GenericHide)
    }

    pub(crate) fn tagged_filters_all(&self) -> NetworkFilterList<'_> {
        self.get_list(NetworkFilterListId::TaggedFiltersAll)
    }

    /// Borrow mutable reference to the regex manager for the ['Blocker`].
    /// Only one caller can borrow the regex manager at a time.
    pub(crate) fn borrow_regex_manager(&self) -> RegexManagerRef<'_> {
        #[cfg(feature = "single-thread")]
        #[allow(unused_mut)]
        let mut manager = self.regex_manager.borrow_mut();
        #[cfg(not(feature = "single-thread"))]
        let mut manager = self.regex_manager.lock().unwrap();

        #[cfg(not(target_arch = "wasm32"))]
        manager.update_time();

        manager
    }

    pub fn check_generic_hide(&self, hostname_request: &Request) -> bool {
        let mut regex_manager = self.borrow_regex_manager();
        self.generic_hide()
            .check(hostname_request, &HashSet::new(), &mut regex_manager)
            .is_some()
    }

    #[cfg(test)]
    pub(crate) fn check_exceptions(&self, request: &Request) -> bool {
        let mut regex_manager = self.borrow_regex_manager();
        self.exceptions()
            .check(request, &HashSet::new(), &mut regex_manager)
            .is_some()
    }

    pub fn check_parameterised(
        &self,
        request: &Request,
        resources: &ResourceStorage,
        matched_rule: bool,
        force_check_exceptions: bool,
    ) -> BlockerResult {
        let mut regex_manager = self.borrow_regex_manager();
        if !request.is_supported {
            return BlockerResult::default();
        }
        let prior_regex_errors = regex_manager.extended_runtime_errors();

        // Check the filters in the following order:
        // 1. $important (not subject to exceptions)
        // 2. redirection ($redirect=resource)
        // 3. normal filters - if no match by then
        // 4. exceptions - if any non-important match of forced

        // Always check important filters
        let important_filter = self
            .importants()
            .check(request, get_no_tags(), &mut regex_manager);

        // only check the rest of the rules if not previously matched
        let filter = if important_filter.is_none() && !matched_rule {
            self.tagged_filters_all()
                .check(request, &self.tags_enabled, &mut regex_manager)
                .or_else(|| {
                    self.filters()
                        .check(request, get_no_tags(), &mut regex_manager)
                })
        } else {
            important_filter
        };

        let exception = match filter.as_ref() {
            // if no other rule matches, only check exceptions if forced to
            None if matched_rule || force_check_exceptions => {
                self.exceptions()
                    .check(request, &self.tags_enabled, &mut regex_manager)
            }
            None => None,
            // If matched an important filter, exceptions don't atter
            Some(f) if f.filter_mask.is_important() => None,
            Some(_) => self
                .exceptions()
                .check(request, &self.tags_enabled, &mut regex_manager),
        };

        let redirect_filters =
            self.redirects()
                .check_all(request, get_no_tags(), regex_manager.deref_mut());

        let cancel_ordinary = redirect_filters.iter().any(|directive| {
            directive.filter_mask.is_exception() && directive.modifier_option.as_deref() == Some("")
        });
        let mut winner = None;
        for directive in &redirect_filters {
            let important = directive.filter_mask.is_important();
            if directive.filter_mask.is_exception() || (cancel_ordinary && !important) {
                continue;
            }
            let Some(token) = directive.modifier_option.as_deref() else {
                continue;
            };
            let (name, priority) = redirect_selector(token);
            let rank = (priority, important);
            if winner.as_ref().is_none_or(|(best, _, _, _)| rank > *best)
                && let Some(resource) = resources.get_redirect_resource(name)
            {
                winner = Some((rank, token, resource, directive.source_independent));
            }
        }
        let winner = winner.filter(|(_, token, _, _)| {
            resources.redirect_allowed(redirect_selector(token).0, &request.request_type)
        });
        let guaranteed_important_redirect = winner
            .as_ref()
            .filter(|((_, important), _, _, source_independent)| *important && *source_independent)
            .map(|((priority, _), token, _, _)| (*priority, (*token).to_owned()));
        // A matching named exception cancels the selected ordinary directive.
        let redirect = winner.and_then(|((_, important), token, resource, _)| {
            (important
                || !redirect_filters.iter().any(|directive| {
                    directive.filter_mask.is_exception()
                        && directive.modifier_option.as_deref() == Some(token)
                }))
            .then_some(resource)
        });

        let important = filter.is_some()
            && filter
                .as_ref()
                .map(|f| f.filter_mask.is_important())
                .unwrap_or_else(|| false);

        let rewritten_url =
            if important || ((filter.is_some() || matched_rule) && exception.is_none()) {
                None
            } else {
                Self::apply_removeparam(&self.removeparam(), request, regex_manager.deref_mut())
            };

        // If something has already matched before but we don't know what, still return a match
        let fallback_match = if matched_rule {
            Some(FilterRuleDebugInfo::default())
        } else {
            None
        };

        BlockerResult {
            regex_incomplete: regex_manager.extended_runtime_errors() != prior_regex_errors,
            filter: filter
                .map(|f| f.debug_data.unwrap_or(FilterRuleDebugInfo::default()))
                .or(fallback_match),
            exception: exception.map(|f| f.debug_data.unwrap_or(FilterRuleDebugInfo::default())),
            important,
            redirect,
            guaranteed_important_redirect,
            rewritten_url,
        }
    }

    fn apply_removeparam(
        removeparam_filters: &NetworkFilterList,
        request: &Request,
        regex_manager: &mut RegexManager,
    ) -> Option<String> {
        enum Selector<'a> {
            Name(&'a str),
            Regex {
                key: u64,
                expression: &'a str,
                insensitive: bool,
            },
        }

        let url = &request.original_url;
        let fragment_start = url.find('#').unwrap_or(url.len());
        let (before, query) = url[..fragment_start].split_once('?')?;
        if query.is_empty() {
            return None;
        }

        let filters = removeparam_filters.check_all(request, get_no_tags(), regex_manager);
        let exceptions: HashSet<_> = filters
            .iter()
            .filter(|filter| {
                filter.filter_mask.is_exception() && !filter.filter_mask.is_important()
            })
            .filter_map(|filter| filter.modifier_option.as_deref())
            .collect();
        let mut selectors = Vec::new();
        for filter in filters
            .iter()
            .filter(|filter| !filter.filter_mask.is_exception())
        {
            let Some(value) = filter.modifier_option.as_deref() else {
                continue;
            };
            if !filter.filter_mask.is_important()
                && (exceptions.contains("") || exceptions.contains(value))
            {
                continue;
            }
            if value.is_empty() {
                return Some(format!("{before}{}", &url[fragment_start..]));
            }
            let (negated, value) = value
                .strip_prefix('~')
                .map_or((false, value), |value| (true, value));
            let selector = match parameter_regex(value) {
                Some((expression, insensitive)) => Selector::Regex {
                    key: filter.key,
                    expression,
                    insensitive,
                },
                None => Selector::Name(value),
            };
            selectors.push((selector, negated));
        }
        if selectors.is_empty() {
            return None;
        }

        let mut changed = false;
        let mut kept = Vec::new();
        for pair in query.split_terminator('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let mut regex_input = None;
            let removed = selectors.iter().any(|(selector, negated)| match selector {
                Selector::Name(key) => (*key == name) != *negated,
                Selector::Regex {
                    key,
                    expression,
                    insensitive,
                } => {
                    let input = regex_input
                        .get_or_insert_with(|| format!("{name}={}", decode_parameter_value(value)));
                    regex_manager
                        .matches_parameter(*key, expression, *insensitive, input)
                        .is_some_and(|matched| matched != *negated)
                }
            });
            changed |= removed;
            if !removed {
                kept.push(if value.is_empty() { name } else { pair });
            }
        }
        if !changed {
            return None;
        }
        let mut output = String::with_capacity(url.len());
        output.push_str(before);
        if !kept.is_empty() {
            output.push('?');
            output.push_str(&kept.join("&"));
        }
        output.push_str(&url[fragment_start..]);
        Some(output)
    }

    /// Given a "main_frame" or "subdocument" request, check if some content security policies
    /// should be injected in the page.
    pub fn get_csp_directives(&self, request: &Request) -> Option<String> {
        use crate::request::RequestType;

        if request.request_type != RequestType::Document
            && request.request_type != RequestType::Subdocument
        {
            return None;
        }

        let mut regex_manager = self.borrow_regex_manager();
        let filters = self
            .csp()
            .check_all(request, &self.tags_enabled, &mut regex_manager);

        if filters.is_empty() {
            return None;
        }

        let mut disabled_directives: HashSet<&str> = HashSet::new();
        let mut enabled_directives: HashSet<&str> = HashSet::new();

        for filter in filters.iter() {
            if filter.filter_mask.is_exception() {
                if let Some(csp_directive) = &filter.modifier_option {
                    disabled_directives.insert(csp_directive);
                } else {
                    // Exception filters with empty `csp` options will disable all CSP
                    // injections for matching pages.
                    return None;
                }
            } else {
                if let Some(csp_directive) = &filter.modifier_option {
                    enabled_directives.insert(csp_directive);
                }
            }
        }

        let mut remaining_directives = enabled_directives.difference(&disabled_directives);

        let mut merged = String::from(*remaining_directives.next()?);

        remaining_directives.for_each(|directive| {
            merged.push(',');
            merged.push_str(directive);
        });

        Some(merged)
    }

    pub(crate) fn from_context(filter_data_context: FilterDataContextRef) -> Self {
        Self {
            filter_data_context,
            tags_enabled: HashSet::new(),
            regex_manager: Default::default(),
        }
    }

    #[cfg(test)]
    pub fn new(network_filters: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let mut filter_set = crate::FilterSet::new(false);
        filter_set.add_filters(network_filters, Default::default());
        let engine = crate::engine::Engine::new_with_filter_set(filter_set);
        Self::from_context(engine.filter_data_context())
    }

    #[cfg(test)]
    pub fn new_debug(network_filters: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        let mut filter_set = crate::FilterSet::new(true);
        filter_set.add_filters(network_filters, Default::default());
        let engine = crate::engine::Engine::new_with_filter_set(filter_set);
        Self::from_context(engine.filter_data_context())
    }

    #[cfg(test)]
    pub fn new_with_list_text(text: String) -> Self {
        let mut filter_set = crate::FilterSet::new(false);
        filter_set.add_filter_list(text, Default::default());
        let engine = crate::engine::Engine::new_with_filter_set(filter_set);
        Self::from_context(engine.filter_data_context())
    }

    pub fn use_tags(&mut self, tags: &[&str]) {
        let tag_set: HashSet<String> = tags.iter().map(|&t| String::from(t)).collect();
        self.tags_with_set(tag_set);
    }

    pub fn enable_tags(&mut self, tags: &[&str]) {
        let tag_set: HashSet<String> = tags
            .iter()
            .map(|&t| String::from(t))
            .collect::<HashSet<_>>()
            .union(&self.tags_enabled)
            .cloned()
            .collect();
        self.tags_with_set(tag_set);
    }

    pub fn disable_tags(&mut self, tags: &[&str]) {
        let tag_set: HashSet<String> = self
            .tags_enabled
            .difference(&tags.iter().map(|&t| String::from(t)).collect())
            .cloned()
            .collect();
        self.tags_with_set(tag_set);
    }

    fn tags_with_set(&mut self, tags_enabled: HashSet<String>) {
        self.tags_enabled = tags_enabled;
    }

    pub fn tags_enabled(&self) -> Vec<String> {
        self.tags_enabled.iter().cloned().collect()
    }

    pub fn set_regex_discard_policy(&self, new_discard_policy: RegexManagerDiscardPolicy) {
        let mut regex_manager = self.borrow_regex_manager();
        regex_manager.set_discard_policy(new_discard_policy);
    }

    #[cfg(feature = "debug-info")]
    pub fn discard_regex(&self, regex_id: u64) {
        let mut regex_manager = self.borrow_regex_manager();
        regex_manager.discard_regex(regex_id);
    }

    #[cfg(feature = "debug-info")]
    pub fn get_regex_debug_info(&self) -> crate::regex_manager::RegexDebugInfo {
        let regex_manager = self.borrow_regex_manager();
        regex_manager.get_debug_info()
    }
}

#[cfg(test)]
#[path = "../tests/unit/blocker.rs"]
mod unit_tests;
