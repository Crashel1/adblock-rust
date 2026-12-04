//! Structures to store network filters to flatbuffer

use std::collections::{HashMap, HashSet};

use flatbuffers::WIPOffset;

use crate::filters::fb_builder::EngineFlatBuilder;
use crate::filters::fb_network::NO_SOURCE_LINE_INFO;
use crate::filters::network::{FilterTokens, NetworkFilter};
use crate::filters::token_selector::TokenSelector;
use crate::utils::TokensBuffer;

use crate::filters::network::NetworkFilterMaskHelper;
use crate::flatbuffers::containers::flat_multimap::FlatMultiMapBuilder;
use crate::flatbuffers::containers::flat_serialize::{FlatBuilder, FlatSerialize};
use crate::optimizer;
use crate::utils::{Hash, ShortHash, to_short_hash};

use super::flat::fb;

pub(crate) enum NetworkFilterListId {
    Csp = 0,
    Exceptions = 1,
    Importants = 2,
    Redirects = 3,
    RemoveParam = 4,
    Filters = 5,
    GenericHide = 6,
    TaggedFiltersAll = 7,
    Size = 8,
}

struct NetworkFilterFlatEntry<'a> {
    filter: WIPOffset<fb::NetworkFilter<'a>>,
    id: Hash,
}

#[derive(Debug, Clone)]
pub(crate) struct NetworkFilterDebugData {
    pub(crate) source_index: u32,
    pub(crate) line_number: u32,
}

impl Default for NetworkFilterDebugData {
    fn default() -> Self {
        Self {
            source_index: NO_SOURCE_LINE_INFO,
            line_number: NO_SOURCE_LINE_INFO,
        }
    }
}

struct NetworkFilterListBuilder<'a, 'f> {
    filter_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
    opt_domains_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
    opt_to_domains_map_builder: FlatMultiMapBuilder<ShortHash, NetworkFilterFlatEntry<'a>>,
    token_frequencies: TokenSelector,
    filters_to_optimize: HashMap<ShortHash, Vec<NetworkFilter<'f>>>,
    tokens_buffer: TokensBuffer,
    optimize: bool,
}

pub(crate) struct NetworkRulesBuilder<'a, 'f> {
    lists: Vec<NetworkFilterListBuilder<'a, 'f>>,
    bad_filter_ids: HashSet<Hash>,
    bad_filter_source_domains: HashMap<Hash, Vec<Hash>>,
    scoped_rules: Vec<(NetworkFilter<'f>, NetworkFilterDebugData)>,
}

impl<'a, 'f> FlatSerialize<'a, EngineFlatBuilder<'a>>
    for (NetworkFilter<'f>, NetworkFilterDebugData)
{
    type Output = WIPOffset<fb::NetworkFilter<'a>>;

    fn serialize(
        (network_filter, debug_data): (NetworkFilter<'f>, NetworkFilterDebugData),
        builder: &mut EngineFlatBuilder<'a>,
    ) -> WIPOffset<fb::NetworkFilter<'a>> {
        let opt_domains = network_filter.opt_domains.as_ref().map(|v| {
            let mut o: Vec<u32> = v
                .iter()
                .map(|x| builder.get_or_insert_unique_domain_hash(x))
                .collect();
            o.sort_unstable();
            o.dedup();
            FlatSerialize::serialize(o, builder)
        });

        let opt_not_domains = network_filter.opt_not_domains.as_ref().map(|v| {
            let mut o: Vec<u32> = v
                .iter()
                .map(|x| builder.get_or_insert_unique_domain_hash(x))
                .collect();
            o.sort_unstable();
            o.dedup();
            FlatSerialize::serialize(o, builder)
        });

        let opt_to_domains = network_filter.opt_to_domains.as_ref().map(|v| {
            let mut o: Vec<u32> = v
                .iter()
                .map(|x| builder.get_or_insert_unique_domain_hash(x))
                .collect();
            o.sort_unstable();
            o.dedup();
            FlatSerialize::serialize(o, builder)
        });

        let opt_not_to_domains = network_filter.opt_not_to_domains.as_ref().map(|v| {
            let mut o: Vec<u32> = v
                .iter()
                .map(|x| builder.get_or_insert_unique_domain_hash(x))
                .collect();
            o.sort_unstable();
            o.dedup();
            FlatSerialize::serialize(o, builder)
        });

        let modifier_option = network_filter
            .modifier_option
            .as_deref()
            .map(|s| builder.create_string(s));

        let hostname = network_filter
            .hostname
            .as_ref()
            .map(|s| builder.create_string(s.as_ref()));

        let tag = network_filter
            .tag
            .as_deref()
            .map(|s| builder.create_string(s));

        let mut filter_iter = network_filter.filter.iter();
        let filter_count = filter_iter.len();

        // Use single_pattern for the common case of 0 or 1 patterns to avoid
        // the overhead of a FlatBuffers vector (extra table + offset indirection).
        let (single_pattern, multi_patterns) = if filter_count <= 1 {
            let single = filter_iter.next().map(|s| builder.create_string(s));
            (single, None)
        } else {
            (
                None,
                Some(FlatSerialize::serialize(
                    filter_iter.collect::<Vec<_>>(),
                    builder,
                )),
            )
        };

        let raw_line = network_filter
            .raw_line
            .as_ref()
            .map(|v| builder.create_string(v.as_ref()));

        fb::NetworkFilter::create(
            builder.raw_builder(),
            &fb::NetworkFilterArgs {
                mask: network_filter.mask.bits(),
                single_pattern,
                multi_patterns,
                modifier_option,
                opt_domains,
                opt_not_domains,
                opt_to_domains,
                opt_not_to_domains,
                hostname,
                tag,
                raw_line,
                source_index: debug_data.source_index,
                line_number: debug_data.line_number,
            },
        )
    }
}

impl<'a, 'f> NetworkFilterListBuilder<'a, 'f> {
    fn new(optimize: bool) -> Self {
        Self {
            filter_map_builder: FlatMultiMapBuilder::with_capacity(1024),
            opt_domains_map_builder: FlatMultiMapBuilder::with_capacity(256),
            opt_to_domains_map_builder: FlatMultiMapBuilder::with_capacity(256),
            token_frequencies: TokenSelector::new(1024),
            filters_to_optimize: HashMap::new(),
            tokens_buffer: TokensBuffer::default(),
            optimize,
        }
    }

    fn add_filter<'line>(
        &mut self,
        network_filter: NetworkFilter<'line>,
        debug_data: NetworkFilterDebugData,
        builder: &mut EngineFlatBuilder<'a>,
        retain: fn(NetworkFilter<'line>) -> NetworkFilter<'f>,
    ) {
        let multi_tokens = network_filter.get_tokens(&mut self.tokens_buffer);

        let id = network_filter.get_id();

        if !self.optimize
            || !optimizer::is_filter_optimizable_by_patterns(&network_filter)
            || multi_tokens != FilterTokens::Empty
        {
            // Serialize now (even if it matches to a bad filter later);
            // Although store the id for later bad-filter pruning.
            let filter = FlatSerialize::serialize((network_filter, debug_data), builder);
            match multi_tokens {
                FilterTokens::Empty => {
                    self.token_frequencies.record_usage(0);
                    self.filter_map_builder
                        .insert(0, NetworkFilterFlatEntry { filter, id });
                }
                FilterTokens::Other => {
                    let token = self
                        .token_frequencies
                        .select_least_used_token(self.tokens_buffer.as_slice());
                    self.token_frequencies.record_usage(token);
                    self.filter_map_builder
                        .insert(to_short_hash(token), NetworkFilterFlatEntry { filter, id });
                }
                FilterTokens::OptDomains => {
                    for token in &self.tokens_buffer {
                        self.opt_domains_map_builder
                            .insert(to_short_hash(*token), NetworkFilterFlatEntry { filter, id });
                    }
                }
                FilterTokens::OptToDomains => {
                    for token in &self.tokens_buffer {
                        self.opt_to_domains_map_builder
                            .insert(to_short_hash(*token), NetworkFilterFlatEntry { filter, id });
                    }
                }
            }
        } else {
            // Defer serialization to the optimizer (pattern map only).
            assert_eq!(multi_tokens, FilterTokens::Empty);

            self.token_frequencies.record_usage(0);
            self.filters_to_optimize
                .entry(0)
                .or_default()
                .push(retain(network_filter));
        }
    }
}

impl<'a> NetworkRulesBuilder<'a, 'static> {
    pub fn add_streamed(&mut self, filter: NetworkFilter<'_>, builder: &mut EngineFlatBuilder<'a>) {
        self.add_retaining(
            filter,
            Default::default(),
            builder,
            NetworkFilter::into_owned,
        );
    }
}

impl<'a, 'f> NetworkRulesBuilder<'a, 'f> {
    pub fn new(optimize: bool) -> Self {
        let lists = (0..NetworkFilterListId::Size as usize)
            .map(|list_id| {
                // Don't optimize removeparam, since it can fuse filters without respecting distinct
                let optimize = optimize && list_id != NetworkFilterListId::RemoveParam as usize;
                NetworkFilterListBuilder::new(optimize)
            })
            .collect::<Vec<_>>();
        Self {
            lists,
            bad_filter_ids: HashSet::with_capacity(1024),
            bad_filter_source_domains: HashMap::new(),
            scoped_rules: Vec::new(),
        }
    }

    pub fn add_filter(
        &mut self,
        filter: NetworkFilter<'f>,
        debug_data: NetworkFilterDebugData,
        builder: &mut EngineFlatBuilder<'a>,
    ) {
        self.add_retaining(filter, debug_data, builder, std::convert::identity);
    }

    fn add_retaining<'line>(
        &mut self,
        filter: NetworkFilter<'line>,
        debug_data: NetworkFilterDebugData,
        builder: &mut EngineFlatBuilder<'a>,
        retain: fn(NetworkFilter<'line>) -> NetworkFilter<'f>,
    ) {
        if filter.is_badfilter() {
            // The identity excludes the cancellation bit.
            self.bad_filter_ids.insert(filter.get_id());
            let unscoped_id = filter.id_with_source_domains(None);
            if let Some(domains) = filter.opt_domains {
                self.bad_filter_source_domains
                    .entry(unscoped_id)
                    .or_default()
                    .extend(domains);
            }
        } else if filter.opt_domains.is_some() {
            self.scoped_rules.push((retain(filter), debug_data));
        } else {
            self.add_active_filter(filter, debug_data, builder, retain);
        }
    }

    fn add_active_filter<'line>(
        &mut self,
        filter: NetworkFilter<'line>,
        debug_data: NetworkFilterDebugData,
        builder: &mut EngineFlatBuilder<'a>,
        retain: fn(NetworkFilter<'line>) -> NetworkFilter<'f>,
    ) {
        // Redirects are independent of blocking behavior.
        if filter.is_redirect() {
            let directive_only = filter.is_exception() || !filter.also_block_redirect();
            self.add_filter_internal(
                filter.clone(),
                debug_data.clone(),
                NetworkFilterListId::Redirects,
                builder,
                retain,
            );
            if directive_only {
                return;
            }
        }
        type FilterId = NetworkFilterListId;

        let list_id: FilterId = if filter.is_csp() {
            FilterId::Csp
        } else if filter.is_removeparam() {
            FilterId::RemoveParam
        } else if filter.is_generic_hide() {
            FilterId::GenericHide
        } else if filter.is_exception() {
            FilterId::Exceptions
        } else if filter.is_important() {
            FilterId::Importants
        } else if filter.tag.is_some() && !filter.is_redirect() {
            // `tag` + `redirect` is unsupported for now.
            FilterId::TaggedFiltersAll
        } else {
            FilterId::Filters
        };

        self.add_filter_internal(filter, debug_data, list_id, builder, retain);
    }

    fn add_filter_internal<'line>(
        &mut self,
        network_filter: NetworkFilter<'line>,
        debug_data: NetworkFilterDebugData,
        list_id: NetworkFilterListId,
        builder: &mut EngineFlatBuilder<'a>,
        retain: fn(NetworkFilter<'line>) -> NetworkFilter<'f>,
    ) {
        self.lists[list_id as usize].add_filter(network_filter, debug_data, builder, retain);
    }
}

impl<'a> FlatSerialize<'a, EngineFlatBuilder<'a>> for NetworkFilterFlatEntry<'a> {
    type Output = WIPOffset<fb::NetworkFilter<'a>>;

    fn serialize(
        value: Self,
        _builder: &mut EngineFlatBuilder<'a>,
    ) -> WIPOffset<fb::NetworkFilter<'a>> {
        value.filter
    }
}

impl<'a, 'f> FlatSerialize<'a, EngineFlatBuilder<'a>> for NetworkRulesBuilder<'a, 'f> {
    type Output =
        WIPOffset<flatbuffers::Vector<'a, flatbuffers::ForwardsUOffset<fb::NetworkFilterList<'a>>>>;

    fn serialize(mut value: Self, builder: &mut EngineFlatBuilder<'a>) -> Self::Output {
        for (mut filter, debug_data) in std::mem::take(&mut value.scoped_rules) {
            let id = filter.id_with_source_domains(None);
            if let Some(cancelled) = value.bad_filter_source_domains.get(&id)
                && let Some(domains) = &mut filter.opt_domains
            {
                domains.retain(|domain| !cancelled.contains(domain));
                if domains.is_empty() {
                    continue;
                }
            }
            value.add_active_filter(filter, debug_data, builder, std::convert::identity);
        }
        let mut serialized_lists = vec![];

        for mut rule_list in value.lists {
            if !rule_list.filters_to_optimize.is_empty() {
                // Sort entries for deterministic iteration order.
                let mut optimizable_entries: Vec<_> =
                    rule_list.filters_to_optimize.drain().collect();
                optimizable_entries.sort_unstable_by_key(|(token, _)| *token);

                for (token, mut v) in optimizable_entries {
                    v.retain(|f| !value.bad_filter_ids.contains(&f.get_id()));
                    let optimized = optimizer::optimize(v);

                    for filter in optimized {
                        let id = filter.get_id();
                        let filter =
                            FlatSerialize::serialize((filter, Default::default()), builder);
                        rule_list
                            .filter_map_builder
                            .insert(token, NetworkFilterFlatEntry { filter, id });
                    }
                }
            }

            // Prune already-serialized entries that were cancelled by a $badfilter.
            rule_list
                .filter_map_builder
                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));
            rule_list
                .opt_domains_map_builder
                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));
            rule_list
                .opt_to_domains_map_builder
                .retain_by_value(|entry| !value.bad_filter_ids.contains(&entry.id));

            let flat_filter_map =
                FlatMultiMapBuilder::finish(rule_list.filter_map_builder, builder);
            let flat_opt_domains_map =
                FlatMultiMapBuilder::finish(rule_list.opt_domains_map_builder, builder);
            let flat_opt_to_domains_map =
                FlatMultiMapBuilder::finish(rule_list.opt_to_domains_map_builder, builder);

            serialized_lists.push(fb::NetworkFilterList::create(
                builder.raw_builder(),
                &fb::NetworkFilterListArgs {
                    filter_map_index: Some(flat_filter_map.keys),
                    filter_map_values: Some(flat_filter_map.values),
                    opt_domains_map_index: Some(flat_opt_domains_map.keys),
                    opt_domains_map_values: Some(flat_opt_domains_map.values),
                    opt_to_domains_map_index: Some(flat_opt_to_domains_map.keys),
                    opt_to_domains_map_values: Some(flat_opt_to_domains_map.values),
                },
            ));
        }

        FlatSerialize::serialize(serialized_lists, builder)
    }
}
