//! Models in the store: added or removed, their layers' digests, and their license.

use std::collections::{BTreeMap, BTreeSet};

use super::compare::{checks, open_in, Found};
use super::key;
use super::scope::{closed_everywhere, closed_for, same_model_filter, INVENTORY};
use crate::diff::{Change, Item, LicenseEntry, LicenseState, Side};
use crate::evidence::Ref;
use crate::id::ModelId;
use crate::model::{LayerRole, LicenseText, Model};
use crate::session::Session;
use crate::text::UntrustedText;

const LICENSE: &str = "model_store.license";

pub(super) fn compare(b: &Session, c: &Session, found: &mut Found) {
    let was: BTreeMap<&ModelId, &Model> = b.models.iter().map(|m| (&m.id, m)).collect();
    let is: BTreeMap<&ModelId, &Model> = c.models.iter().map(|m| (&m.id, m)).collect();
    let same_filter = same_model_filter(b, c);
    for (id, before) in &was {
        match is.get(id) {
            Some(after) => {
                layers(b, c, before, after, found);
                license(b, c, before, after, found);
            }
            None => {
                let removed = Change::ModelRemoved {
                    model: (*id).clone(),
                    name: before.name.clone(),
                };
                presence(c, same_filter, id, removed, Side::Current, found);
            }
        }
    }
    for (id, after) in &is {
        if !was.contains_key(id) {
            let added = Change::ModelAdded {
                model: (*id).clone(),
                name: after.name.clone(),
            };
            presence(b, same_filter, id, added, Side::Baseline, found);
        }
    }
}

/// A model on one side only: `change`, when `absent` (the other session) inventoried the whole
/// store under the same model filter. Under another filter the request differs; with the
/// inventory open, the coverage does.
fn presence(
    absent: &Session,
    same_filter: bool,
    model: &ModelId,
    change: Change,
    side: Side,
    found: &mut Found,
) {
    let item = || Item::Model {
        model: model.clone(),
    };
    if !same_filter {
        found.not_asked(item(), checks(&[INVENTORY]), side);
    } else if closed_everywhere(absent, INVENTORY) {
        found.changes.push(change);
    } else {
        found.unjudged(item(), checks(&[INVENTORY]), side);
    }
}

/// A layer's place in its manifest: its role, its media type, and its position among the
/// layers with both.
struct Layer<'m> {
    role: LayerRole,
    media_type: Option<&'m UntrustedText>,
    ordinal: u32,
    digest: &'m UntrustedText,
}

fn keyed_layers(m: &Model) -> BTreeMap<String, Layer<'_>> {
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut out = BTreeMap::new();
    for l in &m.layers {
        let kind = key(&(l.role, &l.media_type));
        let n = seen.entry(kind.clone()).or_insert(0);
        let ordinal = *n;
        *n += 1;
        let layer = Layer {
            role: l.role,
            media_type: l.media_type.as_ref(),
            ordinal,
            digest: &l.digest,
        };
        out.insert(format!("{kind}#{ordinal}"), layer);
    }
    out
}

/// Layers on both sides whose digests differ, and layers on one side only. They are compared
/// when `model_store.inventory` is closed for the model's manifest on both sides: the layers of a
/// manifest that changed while it was read support no claim. When it is open on a side and the
/// layers differ, that is not comparable.
fn layers(b: &Session, c: &Session, before: &Model, after: &Model, found: &mut Found) {
    let (was, is) = (keyed_layers(before), keyed_layers(after));
    let keys: BTreeSet<&String> = was.keys().chain(is.keys()).collect();
    let mut changed = vec![];
    for k in keys {
        let (bl, cl) = (was.get(k), is.get(k));
        let (baseline, current) = (bl.map(|l| l.digest), cl.map(|l| l.digest));
        if baseline == current {
            continue;
        }
        let Some(l) = bl.or(cl) else { continue };
        changed.push(Change::LayerChanged {
            model: after.id.clone(),
            role: l.role,
            media_type: l.media_type.cloned(),
            ordinal: l.ordinal,
            baseline: baseline.cloned(),
            current: current.cloned(),
        });
    }
    if changed.is_empty() {
        return;
    }
    let was_open = !closed_for(b, &[INVENTORY], &Ref::Instance(before.manifest.clone()));
    let is_open = !closed_for(c, &[INVENTORY], &Ref::Instance(after.manifest.clone()));
    if was_open || is_open {
        let item = Item::Model {
            model: after.id.clone(),
        };
        found.unjudged(item, checks(&[INVENTORY]), open_in(was_open, is_open));
    } else {
        found.changes.extend(changed);
    }
}

/// What a session recorded of the license layer that `license` is the text of, once
/// `model_store.license` is closed: no `license` then means no license layer.
fn first_license(m: &Model) -> LicenseState {
    match &m.license {
        None => LicenseState::NoLayer,
        Some(LicenseText { spdx: Some(id), .. }) => LicenseState::Spdx { id: id.clone() },
        Some(_) => LicenseState::Unidentified,
    }
}

/// What a session recorded of every license layer of a model, under the same condition.
fn license_state(m: &Model) -> LicenseState {
    if m.more_licenses.is_empty() {
        return first_license(m);
    }
    LicenseState::Several {
        licenses: m
            .license
            .iter()
            .chain(m.more_licenses.iter().flatten())
            .map(|l| LicenseEntry {
                artifact: l.artifact.clone(),
                spdx: l.spdx.clone(),
            })
            .collect(),
    }
}

/// The licenses, compared when `model_store.license` is closed for the model on both sides.
/// When it is open on a side and what the two recorded differs, that is not comparable.
///
/// A session written before `more_licenses` closed the check on the first license layer alone.
/// Against one, the first licenses are compared, and the others are not comparable when the
/// manifests name other digests for them.
fn license(b: &Session, c: &Session, before: &Model, after: &Model, found: &mut Found) {
    let scope = Ref::Model(after.id.clone());
    let was_open = !closed_for(b, &[LICENSE], &scope);
    let is_open = !closed_for(c, &[LICENSE], &scope);
    let item = Item::License {
        model: after.id.clone(),
    };
    if was_open || is_open {
        let recorded = |m: &Model| {
            (
                m.license_layer().is_some(),
                m.license.clone(),
                m.more_licenses.clone(),
            )
        };
        if recorded(before) != recorded(after) {
            found.unjudged(item, checks(&[LICENSE]), open_in(was_open, is_open));
        }
        return;
    }
    let (was_partial, is_partial) = (
        !before.records_every_license_layer(),
        !after.records_every_license_layer(),
    );
    let state = if was_partial || is_partial {
        first_license
    } else {
        license_state
    };
    let (baseline, current) = (state(before), state(after));
    if baseline != current {
        found.changes.push(Change::LicenseChanged {
            model: after.id.clone(),
            baseline,
            current,
        });
    } else if was_partial || is_partial {
        let digests = |m: &Model| -> Vec<UntrustedText> {
            m.more_license_layers().map(|l| l.digest.clone()).collect()
        };
        if digests(before) != digests(after) {
            found.unjudged(item, checks(&[LICENSE]), open_in(was_partial, is_partial));
        }
    }
}
