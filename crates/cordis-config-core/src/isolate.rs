use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Opaque identifier for a service isolation realm (maps 1:1 to a JS `Symbol` on the JS host).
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
    /// Whether the provider's context has an associated fiber.
    pub has_fiber: bool,
    /// Whether the provider's context resolves the service name through the isolation boundary.
    pub inside: bool,
}

/// Serializable input snapshot for computing an isolation update plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolateSnapshot {
    /// Effective isolate map of the parent context (including inherited entries).
    pub parent_map: BTreeMap<String, RealmId>,
    /// Effective isolate map of this spec's boundary before the update (including inherited entries).
    pub old_map: BTreeMap<String, RealmId>,
    /// The spec's declared `isolate` entries.
    pub spec_isolate: BTreeMap<String, IsolateTarget>,
    /// Already-allocated local realm IDs owned by this spec (`this._realm`).
    pub existing_local_realms: BTreeMap<String, RealmId>,
    /// Already-mapped global realm IDs keyed by `(service_name, label)`.
    pub existing_global_realms: BTreeMap<(String, String), RealmId>,
    /// Fixed realm ID for the `"spec"` service (`this._specRealm`).
    pub spec_realm: RealmId,
    /// Next unused `RealmId` to allocate for newly needed local/global realms.
    pub next_realm_id: RealmId,
    /// Active service providers indexed by `(service_name, realm_id)`.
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
    /// New local realms to allocate and store in `this._realm`.
    pub new_local_realms: Vec<NewLocalRealm>,
    /// New global realms to resolve via `accessGlobal(name, label)`.
    pub new_global_realms: Vec<NewGlobalRealm>,
    /// Own entries to place on the boundary isolate map (whose prototype is set to `parent[Context.isolate]`).
    pub new_own_entries: BTreeMap<String, RealmId>,
    /// Service implementations to move between realm slots in `ServiceRegistry.store`.
    pub transfers: Vec<RealmTransfer>,
    /// Service diffs requiring side-0 and side-1 notifications.
    pub notifications: Vec<IsolateNotification>,
    /// Non-fatal warnings (e.g. provider without an active fiber).
    pub warnings: Vec<String>,
}

/// Computes the exact isolation map update, service realm transfers, and notification
/// diff matching `Spec._updateIsolate()` in `packages/spec/src/index.ts`.
pub fn plan_isolate(snapshot: &IsolateSnapshot) -> IsolatePlan {
    let mut next_id = snapshot.next_realm_id;
    let mut new_local_realms = Vec::new();
    let mut new_global_realms = Vec::new();
    let mut new_own_entries = BTreeMap::new();

    // step 1: generate new isolate map (effective = parent_map overlaid with new_own_entries)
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

    // the realm of the `spec` service is fixed, so it never takes part in the diff
    new_own_entries.insert("spec".to_string(), snapshot.spec_realm);
    new_effective.insert("spec".to_string(), snapshot.spec_realm);

    // step 2: generate service diff
    let mut all_names: BTreeSet<&str> = BTreeSet::new();
    for name in snapshot.old_map.keys() {
        all_names.insert(name.as_str());
    }
    for name in new_effective.keys() {
        all_names.insert(name.as_str());
    }

    let mut notifications = Vec::new();
    let mut transfers = Vec::new();
    let mut warnings = Vec::new();

    for name in all_names {
        let old_realm = snapshot.old_map.get(name).copied();
        let new_realm = new_effective.get(name).copied();
        if old_realm == new_realm {
            continue;
        }

        let mut diff_entry: Option<(Option<RealmId>, Option<RealmId>, bool)> = None;
        for realm in [old_realm, new_realm].into_iter().flatten() {
            let Some(provider) = snapshot.providers.get(&(name.to_string(), realm)) else {
                continue;
            };
            if !provider.has_fiber {
                warnings.push(format!("expected service {name} to be implemented"));
                continue;
            }
            diff_entry = Some((old_realm, new_realm, provider.inside));
            if !provider.inside {
                break;
            }
        }

        if let Some((old_r, new_r, inside)) = diff_entry {
            // step 4: plan service impl transfer if inside && impl exists at old_r && not at new_r
            if inside {
                if let (Some(from_realm), Some(to_realm)) = (old_r, new_r) {
                    let has_from = snapshot
                        .providers
                        .contains_key(&(name.to_string(), from_realm));
                    let has_to = snapshot
                        .providers
                        .contains_key(&(name.to_string(), to_realm));
                    if has_from && !has_to {
                        transfers.push(RealmTransfer {
                            name: name.to_string(),
                            from_realm,
                            to_realm,
                        });
                    }
                }
            }

            notifications.push(IsolateNotification {
                name: name.to_string(),
                old_realm: old_r,
                new_realm: new_r,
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
