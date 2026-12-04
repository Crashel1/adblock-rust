//! This file contains the implementation of network filter matching logic for a filtering system.
//! It provides functions to check if a given network request matches specific filter patterns based
//! on various criteria, including hostname anchoring, pattern matching, and regular expressions.
//! The file also handles domain-specific options and ensures that requests are filtered according
//! to their type, protocol, and party (first-party or third-party). The code is designed to
//! efficiently determine if a request should be blocked or allowed based on the defined filters.

use memchr::memmem;

use crate::filters::network::{NetworkFilterMask, NetworkFilterMaskHelper};
use crate::regex_manager::RegexManager;
use crate::request;
use crate::utils::{self, Hash};
use std::collections::HashMap;

fn hostname_anchor_ends<'a>(
    hostname: &'a str,
    prefix: &'a str,
    wildcard: bool,
) -> impl Iterator<Item = usize> + 'a {
    let after_dot = usize::from(!prefix.starts_with('.'));
    std::iter::once(0)
        .chain(
            hostname
                .match_indices('.')
                .map(move |(index, _)| index + after_dot),
        )
        .filter_map(move |start| {
            let rest = hostname[start..].strip_prefix(prefix)?;
            (wildcard
                || prefix.ends_with('.')
                || prefix.is_empty()
                || rest.is_empty()
                || rest.starts_with('.'))
            .then_some(hostname.len() - rest.len())
        })
}

pub(crate) fn is_url_token(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '%'
}

fn checks_token_edges(mask: NetworkFilterMask, url: &str, start: usize, width: usize) -> bool {
    let boundary = |index: usize| {
        url.as_bytes()
            .get(index)
            .is_none_or(|&byte| !is_url_token(byte.into()))
    };
    (!mask.contains(NetworkFilterMask::TOKEN_BOUNDARY) || start == 0 || boundary(start - 1))
        && (!mask.contains(NetworkFilterMask::TOKEN_END_BOUNDARY) || boundary(start + width))
}

// pattern
fn check_pattern_plain_filter_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if filters.len() == 0 {
        return true;
    }

    let request_url = request.get_url(mask.match_case());
    filters.any(|filter| {
        memmem::find_iter(request_url.as_bytes(), filter.as_bytes())
            .any(|start| checks_token_edges(mask, request_url, start, filter.len()))
    })
}

// pattern|
fn check_pattern_right_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if filters.len() == 0 {
        return true;
    }
    let request_url = request.get_url(mask.match_case());
    filters.any(|f| {
        request_url.ends_with(f)
            && checks_token_edges(mask, request_url, request_url.len() - f.len(), f.len())
    })
}

// |pattern
fn check_pattern_left_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if filters.len() == 0 {
        return true;
    }
    let request_url = request.get_url(mask.match_case());
    filters.any(|f| request_url.starts_with(f))
}

// |pattern|
fn check_pattern_left_right_anchor_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    request: &request::Request,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if filters.len() == 0 {
        return true;
    }
    let request_url = request.get_url(mask.match_case());
    filters.any(|f| request_url == f)
}

// pattern*^
fn check_pattern_regex_filter_at<'a, FiltersIter>(
    mask: NetworkFilterMask,
    filters: FiltersIter,
    key: u64,
    request: &request::Request,
    start_from: usize,
    regex_manager: &mut RegexManager,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    let request_url = request.get_url(mask.match_case() || mask.is_complete_regex());
    regex_manager.matches(mask, filters, key, &request_url[start_from..])
}

fn check_pattern_regex_filter<'a, FiltersIter>(
    mask: NetworkFilterMask,
    mut filters: FiltersIter,
    key: u64,
    request: &request::Request,
    regex_manager: &mut RegexManager,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator,
{
    if mask.intersects(NetworkFilterMask::TOKEN_BOUNDARY | NetworkFilterMask::TOKEN_END_BOUNDARY)
        && let Some(filter) = filters.next()
    {
        // Wildcard selectors are checked after token dispatch. A separate
        // occurrence can supply the token even if the match starts mid-token.
        let mut tokens = filter.split(|ch| !is_url_token(ch));
        let token = if mask.contains(NetworkFilterMask::TOKEN_BOUNDARY) {
            tokens.next()
        } else {
            tokens.next_back()
        };
        if !token.is_some_and(|token| {
            let prefix = &token[..token.len().min(7)];
            request
                .get_url(false)
                .split(|ch| !is_url_token(ch))
                .any(|part| {
                    if token.len() < 7 {
                        part == prefix
                    } else {
                        part.starts_with(prefix)
                    }
                })
        }) {
            return false;
        }
        return check_pattern_regex_filter_at(
            mask,
            std::iter::once(filter),
            key,
            request,
            0,
            regex_manager,
        );
    }
    check_pattern_regex_filter_at(mask, filters, key, request, 0, regex_manager)
}

fn check_hostname_pattern<'a, FiltersIter>(
    mask: NetworkFilterMask,
    filters: FiltersIter,
    prefix: &'a str,
    key: u64,
    request: &request::Request,
    regex_manager: &mut RegexManager,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator + Clone,
{
    let wildcard = mask.contains(NetworkFilterMask::IS_HOSTNAME_REGEX);
    let left = mask.is_left_anchor();
    let right = mask.is_right_anchor();
    let url = request.get_url(mask.match_case());
    let Some(hostname) = request
        .url_lower_cased
        .get(request.hostname_start..request.hostname_end)
    else {
        return false;
    };
    hostname_anchor_ends(hostname, prefix, wildcard).any(|end| {
        if filters.len() == 0 {
            if prefix.is_empty() || !right || left {
                return true;
            }
            return matches!(&hostname[end..], "" | ".");
        }
        let url_index = if prefix.is_empty() && end == 0 {
            0
        } else {
            request.hostname_start + end
        };
        let Some(suffix) = url.get(url_index..) else {
            return false;
        };
        if mask.is_regex() {
            return regex_manager.matches(mask, filters.clone(), key, suffix);
        }
        filters.clone().any(|filter| match (left, right) {
            (true, true) => suffix == filter,
            (true, false) => suffix.starts_with(filter),
            (false, true) => suffix.ends_with(filter),
            (false, false) => suffix.contains(filter),
        })
    })
}

/// Efficiently checks if a certain network filter matches against a network
/// request.
pub fn check_pattern<'a, FiltersIter>(
    mask: NetworkFilterMask,
    filters: FiltersIter,
    hostname: Option<&'a str>,
    key: u64,
    request: &request::Request,
    regex_manager: &mut RegexManager,
) -> bool
where
    FiltersIter: Iterator<Item = &'a str> + ExactSizeIterator + Clone,
{
    if mask.is_hostname_anchor() {
        check_hostname_pattern(
            mask,
            filters,
            hostname.expect("hostname-anchored filter"),
            key,
            request,
            regex_manager,
        )
    } else if mask.is_regex() || mask.is_complete_regex() {
        check_pattern_regex_filter(mask, filters, key, request, regex_manager)
    } else if mask.is_left_anchor() && mask.is_right_anchor() {
        check_pattern_left_right_anchor_filter(mask, filters, request)
    } else if mask.is_left_anchor() {
        check_pattern_left_anchor_filter(mask, filters, request)
    } else if mask.is_right_anchor() {
        check_pattern_right_anchor_filter(mask, filters, request)
    } else {
        check_pattern_plain_filter_filter(mask, filters, request)
    }
}

#[inline]
pub fn check_options(mask: NetworkFilterMask, request: &request::Request) -> bool {
    // We first check requests based on type, protocol and party. This is really
    // cheap and should be done first.
    mask.check_cpt_allowed(&request.request_type)
        && (mask.first_party() || request.is_third_party)
        && (mask.third_party() || !request.is_third_party)
        && (!request.is_https || mask.for_https())
        && (!request.is_http || mask.for_http())
        && NetworkFilterMask::check_method_allowed(mask, request.method.as_ref())
}

#[inline]
pub fn check_included_domains_mapped(
    opt_domains: Option<&[u32]>,
    hostname_hashes: Option<&[Hash]>,
    mapping: &HashMap<Hash, u32>,
) -> bool {
    // Hostname must be among these domains to match
    if let Some(included_domains) = opt_domains.as_ref() {
        if let Some(hashes) = hostname_hashes {
            if hashes.iter().all(|h| {
                mapping
                    .get(h)
                    .is_none_or(|index| !utils::bin_lookup(included_domains, *index))
            }) {
                return false;
            }
        } else {
            // If there are domain restrictions but no hostname, we can't apply the rule
            return false;
        }
    }
    true
}

#[inline]
pub fn check_excluded_domains_mapped(
    opt_not_domains: Option<&[u32]>,
    hostname_hashes: Option<&[Hash]>,
    mapping: &HashMap<Hash, u32>,
) -> bool {
    if let Some(excluded_domains) = opt_not_domains.as_ref() {
        if let Some(hashes) = hostname_hashes {
            if hashes.iter().any(|h| {
                mapping
                    .get(h)
                    .is_some_and(|index| utils::bin_lookup(excluded_domains, *index))
            }) {
                return false;
            }
        } else {
            // If there are domain restrictions but no hostname
            // (i.e. about:blank for source), apply the rule anyway.
            return true;
        }
    }

    true
}

#[cfg(test)]
#[path = "../../tests/unit/filters/network_matchers.rs"]
mod unit_tests;
