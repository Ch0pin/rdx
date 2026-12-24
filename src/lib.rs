pub mod alternate_source;
mod annotation_usage;
mod annotation_values;
pub mod apk;
pub mod app_icon;
pub mod background_index;
pub mod bytecode;
pub mod engine;
pub mod engines;
pub mod export;
pub mod load_limits;
pub mod native_call_values;
pub mod native_calls;
pub mod native_cfg;
pub mod native_constructors;
pub mod native_dex;
pub mod native_dominators;
pub mod native_engine;
pub mod native_hierarchy;
pub mod native_ir;
pub mod native_java;
pub mod native_resources;
pub mod native_ssa;
pub mod native_types;
pub mod plugin;
pub mod plugin_analysis;
pub mod transport;

pub mod native_method;
pub mod package_container;
pub mod project_file;
pub mod project_snapshot;

pub mod resource_search;
pub mod resource_table;

pub mod native_xrefs;
pub mod usage_index;

pub mod framework_assets;
pub mod frida_snippet;
pub mod mcp;

pub mod call_graph;

mod field_references;
mod lambda_branch;
mod lambda_case_callers;
pub mod manifest_summary;
mod source_coverage;

pub mod allocation_references;
pub mod config_consumers;
mod method_lookup;

pub mod integer_references;

mod identifier_search;
mod package_scope;

mod call_arguments;

mod guard_summary;
mod hook_targets;
mod network_hook_maps;
mod network_stacks;

mod retained_budget;
pub mod source_text;

pub mod search;
pub mod search_index;
pub mod session_cache;
