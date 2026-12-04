use memchr::memrchr as find_char_reverse;

use super::network::NetworkFilterError;
use crate::request::RequestMethod;

#[derive(Clone, Copy)]
pub(crate) enum NetworkFilterLeftAnchor {
    /// A `||` token, which represents a match to the start of a domain or subdomain segment.
    DoublePipe,
    /// A `|` token, which represents a match to the exact start of the URL.
    SinglePipe,
}

#[derive(Clone, Copy)]
pub(crate) enum NetworkFilterRightAnchor {
    /// A `|` token, which represents a match to the exact end of the URL.
    SinglePipe,
}

/// Pattern for a network filter, describing what URLs to match against.
#[derive(Clone)]
pub(crate) struct NetworkFilterPattern {
    pub(crate) left_anchor: Option<NetworkFilterLeftAnchor>,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) right_anchor: Option<NetworkFilterRightAnchor>,
}

/// Parses a pipe-delimited string of domains into a vector of domain entries with negation flags.
/// Splits the input string by '|', strips '~' prefixes to mark negated domains,
/// and filters out entries that are regex patterns.
fn parse_pipe_delimited_domains<'a>(
    value: &'a str,
) -> Result<Vec<(bool, &'a str)>, NetworkFilterError> {
    let domains: Vec<(bool, &'a str)> = value
        .split('|')
        .map(|domain| {
            if let Some(negated_domain) = domain.strip_prefix('~') {
                (false, negated_domain)
            } else {
                (true, domain)
            }
        })
        .filter(|(_, d)| !(d.starts_with('/') && d.ends_with('/')))
        .collect();
    if domains.is_empty() {
        return Err(NetworkFilterError::NoSupportedDomains);
    }
    Ok(domains)
}

/// Any option that appears on the right side of a network filter as initiated by a `$` character.
/// All `bool` arguments below are `true` if the option stands alone, or `false` if the option is
/// negated using a prepended `~`.
#[derive(Clone)]
pub(crate) enum NetworkFilterOption<'a> {
    Domain(Vec<(bool, &'a str)>),
    To(Vec<(bool, &'a str)>),
    Badfilter,
    Important,
    MatchCase,
    ThirdParty(bool),
    FirstParty(bool),
    Tag(&'a str),
    Redirect(&'a str),
    RedirectRule(&'a str),
    Csp(Option<&'a str>),
    Removeparam(&'a str),
    Generichide,
    Document(bool),
    Image(bool),
    Media(bool),
    Object(bool),
    Other(bool),
    Ping(bool),
    Popup(bool),
    Script(bool),
    Stylesheet(bool),
    Subdocument(bool),
    XmlHttpRequest(bool),
    Websocket(bool),
    Font(bool),
    All,
    Method(Vec<(bool, RequestMethod)>),
}

impl NetworkFilterOption<'_> {
    pub fn is_content_type(&self) -> bool {
        matches!(
            self,
            Self::Document(..)
                | Self::Image(..)
                | Self::Media(..)
                | Self::Object(..)
                | Self::Other(..)
                | Self::Ping(..)
                | Self::Script(..)
                | Self::Stylesheet(..)
                | Self::Subdocument(..)
                | Self::XmlHttpRequest(..)
                | Self::Websocket(..)
                | Self::Font(..)
                | Self::All
        )
    }

    pub fn is_redirection(&self) -> bool {
        matches!(self, Self::Redirect(..) | Self::RedirectRule(..))
    }
}

/// Abstract syntax representation of a network filter. This representation can fully specify the
/// string representation of a filter as written, with the exception of aliased options like `1p`
/// or `ghide`. This allows separation of concerns between parsing and interpretation.
pub(crate) struct AbstractNetworkFilter<'a> {
    pub(crate) exception: bool,
    pub(crate) pattern: NetworkFilterPattern,
    pub(crate) options: Option<Vec<NetworkFilterOption<'a>>>,
}

impl AbstractNetworkFilter<'_> {
    pub(crate) fn parse<'a>(
        line: &'a str,
    ) -> Result<AbstractNetworkFilter<'a>, NetworkFilterError> {
        let mut filter_index_start: usize = 0;
        let mut filter_index_end: usize = line.len();

        let mut exception = false;
        if line.starts_with("@@") {
            filter_index_start += 2;
            exception = true;
        }

        let options = if let Some((pattern, raw_options)) = split_network_rule_options(line) {
            if raw_options.is_empty() {
                return Err(NetworkFilterError::UnrecognisedOption);
            }
            filter_index_end = pattern.len();
            Some(parse_filter_options(raw_options, exception)?)
        } else {
            None
        };

        let left_anchor = if line[filter_index_start..].starts_with("||") {
            filter_index_start += 2;
            Some(NetworkFilterLeftAnchor::DoublePipe)
        } else if line[filter_index_start..].starts_with('|') {
            filter_index_start += 1;
            Some(NetworkFilterLeftAnchor::SinglePipe)
        } else {
            None
        };

        let right_anchor = if filter_index_end > 0
            && filter_index_end > filter_index_start
            && line[..filter_index_end].ends_with('|')
        {
            filter_index_end -= 1;
            Some(NetworkFilterRightAnchor::SinglePipe)
        } else {
            None
        };

        Ok(AbstractNetworkFilter {
            exception,
            pattern: NetworkFilterPattern {
                left_anchor,
                start: filter_index_start,
                end: filter_index_end,
                right_anchor,
            },
            options,
        })
    }
}

fn closing_regex_slash(pattern: &str) -> Option<usize> {
    if !pattern.starts_with('/') {
        return None;
    }
    let bytes = pattern.as_bytes();
    regex_slashes(pattern).find(|&index| {
        let tail = &bytes[index + 1..];
        tail.is_empty()
            || matches!(tail, [b'$', first, ..] if first.is_ascii_alphanumeric() || *first == b'~')
    })
}

fn regex_slashes(pattern: &str) -> impl Iterator<Item = usize> + '_ {
    let mut escaped = false;
    let mut in_class = false;
    pattern
        .bytes()
        .enumerate()
        .skip(1)
        .filter_map(move |(index, byte)| {
            if escaped {
                escaped = false;
                return None;
            }
            match byte {
                b'\\' => escaped = true,
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => return Some(index),
                _ => {}
            }
            None
        })
}

fn parameter_regex_start(option: &str) -> Option<usize> {
    let (name, value) = option.split_once('=')?;
    let predicate = match name {
        "removeparam" | "queryprune" => value,
        "header" | "responseheader" | "requestheader" => value.split_once(':')?.1,
        _ => return None,
    };
    let regex = predicate.strip_prefix('~').unwrap_or(predicate);
    regex.starts_with('/').then_some(option.len() - regex.len())
}

fn parameter_regex_end(pattern: &str, allow_options: bool) -> Option<(usize, bool)> {
    regex_slashes(pattern).find_map(|end| {
        let tail = &pattern[end + 1..];
        let (insensitive, rest) = tail.strip_prefix('i').map_or((false, tail), |s| (true, s));
        (rest.is_empty() || allow_options && rest.starts_with(',')).then_some((end, insensitive))
    })
}

pub(crate) fn parameter_regex(pattern: &str) -> Option<(&str, bool)> {
    pattern.strip_prefix('/')?;
    let (end, insensitive) = parameter_regex_end(pattern, false)?;
    Some((&pattern[..=end], insensitive))
}

/// Separates URL selectors from options containing regular expressions.
pub fn split_network_rule_options(line: &str) -> Option<(&str, &str)> {
    let pattern = line.strip_prefix("@@").unwrap_or(line);
    let prefix = line.len() - pattern.len();
    let regex_option = regex_option_separator(pattern);
    let index = match closing_regex_slash(pattern) {
        Some(end) if regex_option.is_some_and(|offset| offset < end) => prefix + regex_option?,
        Some(end) if end + 1 == pattern.len() => return None,
        Some(end) => prefix + end + 1,
        None => regex_option
            .map(|offset| prefix + offset)
            .or_else(|| find_char_reverse(b'$', line.as_bytes()))?,
    };
    Some((&line[..index], &line[index + 1..]))
}

fn hostname_regex_offset(value: &str) -> Option<usize> {
    let expression = value.strip_prefix('~').unwrap_or(value);
    expression
        .starts_with('/')
        .then_some(value.len() - expression.len())
}

fn hostname_predicate_end(value: &str) -> Option<usize> {
    if let Some(offset) = hostname_regex_offset(value) {
        let end = offset + regex_slashes(&value[offset..]).next()? + 1;
        match value.as_bytes().get(end) {
            None | Some(b'|' | b',') => Some(end),
            _ => None,
        }
    } else {
        Some(value.find(['|', ',']).unwrap_or(value.len()))
    }
}

/// Splits a hostname option without treating a regex's alternations as domain boundaries.
pub fn hostname_predicates(mut value: &str) -> Option<Vec<&str>> {
    let mut predicates = Vec::new();
    loop {
        let end = hostname_predicate_end(value)?;
        predicates.push(&value[..end]);
        match value.as_bytes().get(end) {
            Some(b'|') => value = &value[end + 1..],
            None => return Some(predicates),
            _ => return None,
        }
    }
}

fn address_regex_option_end(option: &str) -> Option<usize> {
    let (name, mut value) = option.split_once('=')?;
    if name == "ipaddress" {
        return hostname_regex_offset(value)
            .and_then(|_| hostname_predicate_end(value))
            .map(|width| name.len() + 1 + width);
    }
    if !matches!(name, "domain" | "from") {
        return None;
    }
    let mut end = name.len() + 1;
    let mut has_regex = false;
    loop {
        has_regex |= hostname_regex_offset(value).is_some();
        let width = hostname_predicate_end(value)?;
        end += width;
        if value.as_bytes().get(width) != Some(&b'|') {
            return has_regex.then_some(end);
        }
        end += 1;
        value = &value[width + 1..];
    }
}

fn regex_option_separator(pattern: &str) -> Option<usize> {
    let mut dollars = pattern.match_indices('$').peekable();
    while let Some((index, _)) = dollars.next() {
        let limit = dollars.peek().map_or(pattern.len(), |&(i, _)| i);
        let options = &pattern[index + 1..];
        let mut offset = 0;
        for field in pattern[index + 1..limit].split(',') {
            if reason_option_end(&options[offset..]).is_some() {
                return Some(index);
            }
            if let Some(start) = parameter_regex_start(field)
                && parameter_regex_end(&options[offset + start..], true).is_some()
            {
                return Some(index);
            }
            if matches!(
                field.split_once('='),
                Some(("domain" | "from" | "ipaddress", _))
            ) && address_regex_option_end(&options[offset..]).is_some()
            {
                return Some(index);
            }
            offset += field.len() + 1;
        }
    }
    None
}

fn reason_option_end(options: &str) -> Option<usize> {
    let reason = options.strip_prefix("reason=")?;
    let mut escaped = false;
    let mut quote = match reason.as_bytes().first() {
        Some(&delimiter @ (b'\'' | b'"')) => Some(delimiter),
        _ => None,
    };
    for (index, byte) in reason
        .bytes()
        .enumerate()
        .skip(usize::from(quote.is_some()))
    {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if quote == Some(byte) {
            quote = None;
        } else if byte == b',' && quote.is_none() {
            return Some("reason=".len() + index);
        }
    }
    quote.is_none().then_some(options.len())
}

fn first_option(options: &str) -> (&str, Option<&str>) {
    let comma = options.find(',').unwrap_or(options.len());
    let end = if let Some(start) = parameter_regex_start(&options[..comma])
        && let Some((end, insensitive)) = parameter_regex_end(&options[start..], true)
    {
        start + end + 1 + usize::from(insensitive)
    } else {
        address_regex_option_end(options)
            .or_else(|| reason_option_end(options))
            .unwrap_or(comma)
    };
    (&options[..end], options.get(end + 1..))
}

/// Yields top-level network rule options.
pub fn network_rule_options(raw_options: &str) -> impl Iterator<Item = &str> {
    let mut remaining = Some(raw_options);
    std::iter::from_fn(move || {
        let (option, rest) = first_option(remaining?);
        remaining = rest;
        Some(option)
    })
}

fn parse_filter_options<'a>(
    raw_options: &'a str,
    exception: bool,
) -> Result<Vec<NetworkFilterOption<'a>>, NetworkFilterError> {
    let mut result = vec![];

    for raw_option in network_rule_options(raw_options) {
        if !raw_option.is_empty() && raw_option.bytes().all(|byte| byte == b'_') {
            continue;
        }
        // Check for negation: ~option
        let negation = raw_option.starts_with('~');
        let maybe_negated_option = raw_option.trim_start_matches('~');

        // Check for options: option=value1|value2
        let (option, argument) = maybe_negated_option
            .split_once('=')
            .map_or((maybe_negated_option, None), |(option, value)| {
                (option, Some(value))
            });
        let value = argument.unwrap_or_default();

        result.push(match (option, negation) {
            ("domain", _) | ("from", _) => {
                NetworkFilterOption::Domain(parse_pipe_delimited_domains(value)?)
            }
            ("to", _) => NetworkFilterOption::To(parse_pipe_delimited_domains(value)?),
            ("badfilter", true) => return Err(NetworkFilterError::NegatedBadFilter),
            ("badfilter", false) => NetworkFilterOption::Badfilter,
            ("important", true) => return Err(NetworkFilterError::NegatedImportant),
            ("important", false) => NetworkFilterOption::Important,
            ("match-case", true) => return Err(NetworkFilterError::NegatedOptionMatchCase),
            ("match-case", false) => NetworkFilterOption::MatchCase,
            ("third-party", negated) | ("3p", negated) => NetworkFilterOption::ThirdParty(!negated),
            ("first-party", negated) | ("1p", negated) => NetworkFilterOption::FirstParty(!negated),
            ("tag", true) => return Err(NetworkFilterError::NegatedTag),
            ("tag", false) => NetworkFilterOption::Tag(value),
            // `rewrite` is the ABP-syntax alias for `redirect`. The `abp-resource:`-prefixed
            // values it uses are shipped by uBO as aliases of the corresponding redirect
            // resources, so no further translation is needed here.
            ("redirect", true) | ("rewrite", true) => {
                return Err(NetworkFilterError::NegatedRedirection);
            }
            ("redirect", false) | ("rewrite", false) => {
                if value.is_empty() {
                    if exception && option == "redirect" && argument.is_none() {
                        NetworkFilterOption::RedirectRule(value)
                    } else {
                        return Err(NetworkFilterError::EmptyRedirection);
                    }
                } else {
                    NetworkFilterOption::Redirect(value)
                }
            }
            ("redirect-rule", true) => return Err(NetworkFilterError::NegatedRedirection),
            ("redirect-rule", false) => {
                if value.is_empty() && !(exception && argument.is_none()) {
                    return Err(NetworkFilterError::EmptyRedirection);
                }

                NetworkFilterOption::RedirectRule(value)
            }
            ("csp", _) => {
                NetworkFilterOption::Csp(if !value.is_empty() { Some(value) } else { None })
            }
            ("removeparam" | "queryprune", true) => {
                return Err(NetworkFilterError::NegatedRemoveparam);
            }
            ("removeparam" | "queryprune", false) => {
                if argument == Some("") {
                    return Err(NetworkFilterError::EmptyRemoveparam);
                }
                NetworkFilterOption::Removeparam(value)
            }
            ("generichide", true) | ("ghide", true) => {
                return Err(NetworkFilterError::NegatedGenericHide);
            }
            ("generichide", false) | ("ghide", false) => NetworkFilterOption::Generichide,
            ("document", _) | ("doc", _) => NetworkFilterOption::Document(!negation),
            ("image", negated) => NetworkFilterOption::Image(!negated),
            ("media", negated) => NetworkFilterOption::Media(!negated),
            ("object", negated) | ("object-subrequest", negated) => {
                NetworkFilterOption::Object(!negated)
            }
            ("other", negated) => NetworkFilterOption::Other(!negated),
            ("ping", negated) | ("beacon", negated) => NetworkFilterOption::Ping(!negated),
            ("popup", negated) => NetworkFilterOption::Popup(!negated),
            ("script", negated) => NetworkFilterOption::Script(!negated),
            ("stylesheet", negated) | ("css", negated) => NetworkFilterOption::Stylesheet(!negated),
            ("subdocument", negated) | ("frame", negated) => {
                NetworkFilterOption::Subdocument(!negated)
            }
            ("xmlhttprequest", negated) | ("xhr", negated) => {
                NetworkFilterOption::XmlHttpRequest(!negated)
            }
            ("websocket", negated) => NetworkFilterOption::Websocket(!negated),
            ("font", negated) => NetworkFilterOption::Font(!negated),
            ("all", true) => return Err(NetworkFilterError::NegatedAll),
            ("all", false) => NetworkFilterOption::All,
            ("method", true) => return Err(NetworkFilterError::UnrecognisedOption),
            ("method", false) => {
                if value.is_empty() {
                    return Err(NetworkFilterError::UnrecognisedOption);
                }
                let methods: Vec<_> = value
                    .split('|')
                    .filter_map(|method| {
                        let (enabled, name) = if let Some(negated) = method.strip_prefix('~') {
                            (false, negated)
                        } else {
                            (true, method)
                        };
                        name.parse::<RequestMethod>()
                            .ok()
                            .filter(|method| *method != RequestMethod::Other)
                            .map(|method| (enabled, method))
                    })
                    .collect();
                if methods.is_empty() {
                    return Err(NetworkFilterError::UnrecognisedOption);
                }
                NetworkFilterOption::Method(methods)
            }
            (_, _) => return Err(NetworkFilterError::UnrecognisedOption),
        });
    }
    if exception
        && result.iter().any(NetworkFilterOption::is_redirection)
        && result
            .iter()
            .any(|option| matches!(option, NetworkFilterOption::Important))
    {
        return Err(NetworkFilterError::UnrecognisedOption);
    }
    Ok(result)
}

#[cfg(test)]
#[path = "../../tests/unit/filters/abstract_network.rs"]
mod unit_tests;
