//! Models in an Ollama-format model store (plan §4.6.7).
//!
//! A [`Model`] records facts only:
//! - the manifest it was read from;
//! - the provenance its path gives;
//! - each layer's digest as written, with the blob instance found for it;
//! - the license text read from each license layer.
//!
//! Whether a blob is missing, malformed, unread, or does not match its digest is derived from those
//! facts and the blob instance's content. It is never stored, so it cannot contradict them. How
//! the lookup of a blob ended is a fact of its own: a blob confirmed absent is not a blob that
//! could not be looked up.

use serde::{Deserialize, Serialize};

use crate::id::{ArtifactId, InstanceId, ModelId, Sha256Hex};
use crate::text::UntrustedText;

/// The media type of a layer that holds a license text.
pub const LICENSE_MEDIA_TYPE: &str = "application/vnd.ollama.image.license";

/// One model: a manifest under `manifests/` and the blobs it references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    /// `model:<root id>/<manifest path under manifests/>`.
    pub id: ModelId,
    /// The name Ollama displays (its shortest unambiguous form).
    pub name: UntrustedText,
    pub manifest: InstanceId,
    pub provenance: ModelProvenance,
    /// The config first, then the layers in manifest order.
    pub layers: Vec<ModelLayer>,
    /// The text of [`Model::license_layer`]: present exactly when its blob was read.
    pub license: Option<LicenseText>,
    /// The texts of [`Model::more_license_layers`], one entry per layer in the same order, `None`
    /// when its blob was not read (#179). Optional on read and written only when not empty, so a
    /// model with at most one license layer keeps its bytes. Empty with more license layers in
    /// `layers`: the session was written before this field, and says nothing of their texts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_licenses: Vec<Option<LicenseText>>,
}

/// Where a model comes from, as its manifest path says: `<registry>/<namespace...>/<model>/<tag>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelProvenance {
    pub registry: UntrustedText,
    /// The parts between the registry and the model, joined with `/`; `None` with three parts.
    pub namespace: Option<UntrustedText>,
    pub model: UntrustedText,
    pub tag: UntrustedText,
}

/// One manifest entry and the blob found for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelLayer {
    pub role: LayerRole,
    pub media_type: Option<UntrustedText>,
    /// As written in the manifest. Well formed only as [`digest_hex`] accepts it.
    pub digest: UntrustedText,
    /// What looking up `blobs/sha256-<hex>` in the manifest's root found.
    pub blob: BlobLookup,
}

/// How the lookup of a layer's blob ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BlobLookup {
    /// The digest is malformed, so no blob was looked up.
    NotLookedUp,
    /// The blob's instance (read or not, as its content says).
    Found { instance: InstanceId },
    /// The lookup completed and nothing is at the path.
    Absent,
    /// The path could not be resolved (permission, too many links, a component that is not a
    /// directory, an I/O error): whether a blob is there is unknown.
    Unresolved { why: UntrustedText },
}

impl BlobLookup {
    /// The blob's instance, when one was found.
    pub fn instance(&self) -> Option<&InstanceId> {
        match self {
            BlobLookup::Found { instance } => Some(instance),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LayerRole {
    Config,
    Layer,
}

/// What was read from a license layer's blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseText {
    /// The license blob's contents.
    pub artifact: ArtifactId,
    /// The SPDX identifier detected in the text, if any.
    pub spdx: Option<String>,
    /// The start of the text.
    pub excerpt: UntrustedText,
}

/// The hex of a well-formed digest: `sha256:` followed by exactly 64 lowercase hex digits.
/// Anything else (uppercase hex, another algorithm, path characters) is malformed.
pub fn digest_hex(digest: &str) -> Option<Sha256Hex> {
    Sha256Hex::new(digest.strip_prefix("sha256:")?).ok()
}

impl Model {
    /// Every layer with the license media type and its index in `layers`, in manifest order.
    pub fn license_layers(&self) -> impl Iterator<Item = (usize, &ModelLayer)> {
        self.layers.iter().enumerate().filter(|(_, l)| {
            l.media_type.as_ref().and_then(UntrustedText::as_str) == Some(LICENSE_MEDIA_TYPE)
        })
    }

    /// The license layer [`Model::license`] is the text of: the first with a well-formed digest.
    pub fn license_layer(&self) -> Option<&ModelLayer> {
        self.license_layers()
            .map(|(_, l)| l)
            .find(|l| l.digest.as_str().and_then(digest_hex).is_some())
    }

    /// The other license layers, in manifest order: all but [`Model::license_layer`], or all but
    /// the first when no digest is well formed.
    pub fn more_license_layers(&self) -> impl Iterator<Item = &ModelLayer> {
        let main = self
            .license_layers()
            .position(|(_, l)| l.digest.as_str().and_then(digest_hex).is_some())
            .unwrap_or(0);
        self.license_layers()
            .enumerate()
            .filter(move |(n, _)| *n != main)
            .map(|(_, (_, l))| l)
    }

    /// Whether the session has an entry for every license layer. It has not when it was written
    /// before `more_licenses`.
    pub fn records_every_license_layer(&self) -> bool {
        self.more_licenses.len() == self.more_license_layers().count()
    }
}
