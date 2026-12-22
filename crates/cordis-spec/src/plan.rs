//! Keyed group diffing, service isolation planning, and host boundary contracts.

pub mod group {
    use std::collections::{HashMap, HashSet};

    use serde::{Deserialize, Serialize};

    use crate::value::{ConfigValue, deep_equal};

    /// Explicit lifecycle action emitted by keyed group reconciliation.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub enum GroupAction {
        Create { id: String, config: ConfigValue },
        Update { id: String, config: ConfigValue },
        Remove { id: String },
    }

    /// Computes the keyed diff between `prev` and `next` declaration lists.
    pub fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
        let prev_map: HashMap<&str, &ConfigValue> = prev
            .iter()
            .filter_map(|d| d.spec_id().map(|id| (id, d)))
            .collect();
        let mut actions = Vec::new();
        let mut next_ids = HashSet::with_capacity(next.len());

        for decl in next {
            let Some(id) = decl.spec_id() else { continue };
            next_ids.insert(id);
            match prev_map.get(id) {
                None => actions.push(GroupAction::Create {
                    id: id.to_owned(),
                    config: decl.clone(),
                }),
                Some(old) if !deep_equal(old, decl) => actions.push(GroupAction::Update {
                    id: id.to_owned(),
                    config: decl.clone(),
                }),
                Some(_) => {}
            }
        }

        for decl in prev {
            if let Some(id) = decl.spec_id()
                && !next_ids.contains(id)
            {
                actions.push(GroupAction::Remove { id: id.to_owned() });
            }
        }
        actions
    }
}

pub mod isolate {
    use std::collections::{BTreeMap, BTreeSet};

    use serde::{Deserialize, Serialize};

    /// Opaque identifier for a service isolation realm.
    pub type RealmId = u32;

    /// Target isolation mode for a service name in `SpecConfig.isolate`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub enum IsolateTarget {
        /// `isolate: { [name]: true }` — isolated in a spec-local realm.
        Local,
        /// `isolate: { [name]: "label" }` — isolated in a named global realm.
        Global(String),
    }

    /// Snapshot of a service provider's registration in a given realm.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ProviderSnapshot {
        pub has_fiber: bool,
        pub inside: bool,
    }

    /// Serializable input snapshot for computing an isolation update plan.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct IsolateSnapshot {
        pub parent_map: BTreeMap<String, RealmId>,
        pub old_map: BTreeMap<String, RealmId>,
        pub spec_isolate: BTreeMap<String, IsolateTarget>,
        pub existing_local_realms: BTreeMap<String, RealmId>,
        pub existing_global_realms: BTreeMap<(String, String), RealmId>,
        pub spec_realm: RealmId,
        pub next_realm_id: RealmId,
        pub providers: BTreeMap<(String, RealmId), ProviderSnapshot>,
    }

    /// A newly allocated local realm to be instantiated by the host.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct NewLocalRealm {
        pub name: String,
        pub realm_id: RealmId,
    }

    /// A newly requested global realm to be resolved by the host (`Symbol.for(...)`).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct NewGlobalRealm {
        pub name: String,
        pub label: String,
        pub realm_id: RealmId,
    }

    /// Explicit instruction to transfer a service implementation from `from_realm` to `to_realm`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RealmTransfer {
        pub name: String,
        pub from_realm: RealmId,
        pub to_realm: RealmId,
    }

    /// Explicit notification instruction for a service whose isolation mapping changed.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct IsolateNotification {
        pub name: String,
        pub old_realm: Option<RealmId>,
        pub new_realm: Option<RealmId>,
        pub inside: bool,
    }

    /// Explicit isolation update plan computed in Rust and applied by the host.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct IsolatePlan {
        pub new_local_realms: Vec<NewLocalRealm>,
        pub new_global_realms: Vec<NewGlobalRealm>,
        pub new_own_entries: BTreeMap<String, RealmId>,
        pub transfers: Vec<RealmTransfer>,
        pub notifications: Vec<IsolateNotification>,
        pub warnings: Vec<String>,
    }

    /// Computes the exact isolation map update, service realm transfers, and notification diff.
    pub fn plan_isolate(snapshot: &IsolateSnapshot) -> IsolatePlan {
        let mut next_id = snapshot.next_realm_id;
        let mut new_local_realms = Vec::new();
        let mut new_global_realms = Vec::new();
        let mut new_own_entries = BTreeMap::new();
        let mut new_effective = snapshot.parent_map.clone();

        for (name, target) in &snapshot.spec_isolate {
            let realm_id = match target {
                IsolateTarget::Local => {
                    if let Some(&existing) = snapshot.existing_local_realms.get(name) {
                        existing
                    } else {
                        let id = next_id;
                        next_id += 1;
                        new_local_realms.push(NewLocalRealm {
                            name: name.clone(),
                            realm_id: id,
                        });
                        id
                    }
                }
                IsolateTarget::Global(label) => {
                    let key = (name.clone(), label.clone());
                    if let Some(&existing) = snapshot.existing_global_realms.get(&key) {
                        existing
                    } else {
                        let id = next_id;
                        next_id += 1;
                        new_global_realms.push(NewGlobalRealm {
                            name: name.clone(),
                            label: label.clone(),
                            realm_id: id,
                        });
                        id
                    }
                }
            };
            new_own_entries.insert(name.clone(), realm_id);
            new_effective.insert(name.clone(), realm_id);
        }

        new_own_entries.insert("spec".to_owned(), snapshot.spec_realm);
        new_effective.insert("spec".to_owned(), snapshot.spec_realm);

        let all_names: BTreeSet<&str> = snapshot
            .old_map
            .keys()
            .chain(new_effective.keys())
            .map(String::as_str)
            .collect();

        let (mut notifications, mut transfers, mut warnings) = (Vec::new(), Vec::new(), Vec::new());

        for name in all_names {
            let old_realm = snapshot.old_map.get(name).copied();
            let new_realm = new_effective.get(name).copied();
            if old_realm == new_realm {
                continue;
            }

            let mut diff_inside = None;
            for realm in [old_realm, new_realm].into_iter().flatten() {
                let Some(provider) = snapshot.providers.get(&(name.to_owned(), realm)) else {
                    continue;
                };
                if !provider.has_fiber {
                    warnings.push(format!("expected service {name} to be implemented"));
                    continue;
                }
                diff_inside = Some(provider.inside);
                if !provider.inside {
                    break;
                }
            }

            if let Some(inside) = diff_inside {
                if inside
                    && let (Some(from_realm), Some(to_realm)) = (old_realm, new_realm)
                    && snapshot
                        .providers
                        .contains_key(&(name.to_owned(), from_realm))
                    && !snapshot
                        .providers
                        .contains_key(&(name.to_owned(), to_realm))
                {
                    transfers.push(RealmTransfer {
                        name: name.to_owned(),
                        from_realm,
                        to_realm,
                    });
                }
                notifications.push(IsolateNotification {
                    name: name.to_owned(),
                    old_realm,
                    new_realm,
                    inside,
                });
            }
        }

        IsolatePlan {
            new_local_realms,
            new_global_realms,
            new_own_entries,
            transfers,
            notifications,
            warnings,
        }
    }
}

pub mod host {
    use std::fmt;

    use serde::{Deserialize, Serialize};

    use super::group::GroupAction;
    use super::isolate::IsolatePlan;
    use crate::value::{ConfigValue, DiagnosticWarning, PathSegment, SourceLocation};

    /// Opaque handle returned by a host after importing a plugin/component module.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ModuleHandle {
        pub id: String,
        pub resolved_specifier: String,
    }

    /// Structured error returned across the `SpecHostBoundary`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HostError {
        pub code: String,
        pub message: String,
        pub location: Option<SourceLocation>,
    }

    impl HostError {
        pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
            Self {
                code: code.into(),
                message: message.into(),
                location: None,
            }
        }

        pub fn with_location(mut self, location: SourceLocation) -> Self {
            self.location = Some(location);
            self
        }
    }

    impl fmt::Display for HostError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}: {}", self.code, self.message)
        }
    }

    impl std::error::Error for HostError {}

    /// Narrow host adapter trait separating pure Rust config state transitions from
    /// runtime-specific behaviors.
    pub trait SpecHostBoundary {
        fn evaluate_expr(
            &mut self,
            expr: &str,
            path: &[PathSegment],
            location: Option<&SourceLocation>,
        ) -> Result<ConfigValue, HostError>;

        fn import_module(
            &mut self,
            specifier: &str,
            base_url: Option<&str>,
        ) -> Result<ModuleHandle, HostError>;

        fn apply_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError>;

        fn apply_isolate_plan(&mut self, plan: &IsolatePlan) -> Result<(), HostError>;

        fn report_warning(&mut self, warning: &DiagnosticWarning);
    }
}
