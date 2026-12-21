use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;

use serde::de::DeserializeOwned;

use crate::loader::{EnvError, EnvValueSource};

use super::EnvDeserializeOptions;
use super::de::{EnvNode, Scalar};

fn format_key_with_source(key: &str, source: Option<&EnvValueSource>) -> String {
    match source {
        Some(source) => format!("{key} [{source}]"),
        None => key.to_string(),
    }
}

fn format_conflict_error(leaf: &Scalar<'_>, nested: Option<&Scalar<'_>>) -> String {
    let leaf_desc = format_key_with_source(leaf.key, leaf.source);
    match nested {
        Some(nested_scalar) => {
            let nested_desc = format_key_with_source(nested_scalar.key, nested_scalar.source);
            format!(
                "conflicting environment keys: {leaf_desc} cannot be both a scalar value and a nested map (conflicts with {nested_desc})"
            )
        }
        None => format!(
            "conflicting environment keys: {leaf_desc} cannot be both a scalar value and a nested map"
        ),
    }
}

fn build_env_tree<'a, I>(
    entries: I,
    nested_separator: &str,
) -> Result<HashMap<Cow<'a, str>, EnvNode<'a>>, EnvError>
where
    I: IntoIterator<Item = (&'a str, Scalar<'a>)>,
{
    let mut root: HashMap<Cow<'a, str>, EnvNode<'a>> = HashMap::new();

    for (path, scalar) in entries {
        if nested_separator.is_empty() {
            root.insert(Cow::Borrowed(path), EnvNode::Leaf(scalar));
            continue;
        }

        let mut segments = path.split(nested_separator).peekable();
        let mut current = &mut root;

        while let Some(segment) = segments.next() {
            let key = Cow::Borrowed(segment);
            if segments.peek().is_none() {
                match current.entry(key) {
                    Entry::Vacant(vacant) => {
                        vacant.insert(EnvNode::Leaf(scalar));
                    }
                    Entry::Occupied(mut occupied) => match occupied.get() {
                        EnvNode::Map(_) => {
                            let nested = occupied.get().first_leaf();
                            return Err(EnvError::Config(format_conflict_error(&scalar, nested)));
                        }
                        EnvNode::Leaf(_) => {
                            occupied.insert(EnvNode::Leaf(scalar));
                        }
                    },
                }
                break;
            }

            current = match current.entry(key) {
                Entry::Vacant(vacant) => {
                    let node = vacant.insert(EnvNode::Map(HashMap::new()));
                    let EnvNode::Map(map) = node else {
                        unreachable!();
                    };
                    map
                }
                Entry::Occupied(occupied) => match occupied.into_mut() {
                    EnvNode::Map(map) => map,
                    EnvNode::Leaf(existing) => {
                        return Err(EnvError::Config(format_conflict_error(
                            existing,
                            Some(&scalar),
                        )));
                    }
                },
            };
        }
    }

    Ok(root)
}

pub(super) fn from_scalars<'a, T, I>(
    entries: I,
    options: &EnvDeserializeOptions,
) -> Result<T, EnvError>
where
    T: DeserializeOwned,
    I: IntoIterator<Item = (&'a str, Scalar<'a>)>,
{
    let root = build_env_tree(entries, &options.nested_separator)?;
    T::deserialize(EnvNode::Map(root)).map_err(|error| EnvError::Config(error.to_string()))
}
