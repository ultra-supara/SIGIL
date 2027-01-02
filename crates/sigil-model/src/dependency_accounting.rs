//! Which source accounts for a declared ELF dependency name. Shared by the analyzer and the
//! validator, so that a saved session cannot close a dependency check that the analyzer would
//! leave open. No I/O.
use crate::{
    Arch, Artifact, BinaryFacts, ContainerFacts, ElfAbi, ElfFacts, ElfType, FileInstance, Format,
    InstanceContent, InstanceId, Relation, Slice, Stability, UntrustedText,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Libraries that a release expects from the operating system or the GPU driver. SIGIL does not
/// examine the host's copy. An exact name match is required: a name that is not listed here
/// stays a gap until someone decides that the host provides it.
pub const HOST_LIBRARIES: [&str; 12] = [
    // glibc
    "ld-linux-aarch64.so.1",
    "ld-linux-x86-64.so.2",
    "libc.so.6",
    "libdl.so.2",
    "libm.so.6",
    "libpthread.so.0",
    "libresolv.so.2",
    "librt.so.1",
    // GCC runtime
    "libgcc_s.so.1",
    "libstdc++.so.6",
    // NVIDIA driver, Vulkan loader
    "libcuda.so.1",
    "libvulkan.so.1",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSource {
    /// A modeled search rule reaches a compatible scanned file.
    Candidate,
    /// A compatible scanned file has this SONAME, but no modeled search rule reaches it. The
    /// loader accepts it if the process has loaded it already.
    ScannedSoname,
    /// One of [`HOST_LIBRARIES`], and no scanned file provides it.
    Host,
    Missing,
}

/// The single slice and facts of a stable, readable ELF placement.
pub fn elf<'a>(
    file: &FileInstance,
    artifacts: &HashMap<&str, &'a Artifact>,
    binaries: &HashMap<&str, &'a BinaryFacts>,
) -> Option<(&'a Artifact, &'a Slice, &'a ElfFacts, &'a ElfAbi)> {
    let InstanceContent::Read { artifact } = &file.content else {
        return None;
    };
    if file.stability != Stability::NoChangeDetected {
        return None;
    }
    let artifact = *artifacts.get(artifact.as_str())?;
    let [slice] = artifact.slices.as_slice() else {
        return None;
    };
    let ContainerFacts::Elf(elf) = &binaries.get(slice.id.as_str())?.container else {
        return None;
    };
    Some((artifact, slice, elf, elf.abi.as_ref()?))
}

pub struct Accounts<'a> {
    candidates: BTreeSet<(&'a InstanceId, &'a UntrustedText)>,
    sonames: BTreeMap<&'a UntrustedText, Vec<(Arch, &'a ElfAbi)>>,
}
impl<'a> Accounts<'a> {
    pub fn new(
        instances: impl IntoIterator<Item = &'a FileInstance>,
        artifacts: &HashMap<&str, &'a Artifact>,
        binaries: &HashMap<&str, &'a BinaryFacts>,
        relations: impl IntoIterator<Item = &'a Relation>,
    ) -> Self {
        let candidates = relations
            .into_iter()
            .filter_map(|relation| match relation {
                Relation::Candidate {
                    needed,
                    context: Some(context),
                    ..
                } => Some((&context.requester, needed)),
                _ => None,
            })
            .collect();
        let mut sonames: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for file in instances {
            let Some((artifact, slice, elf, abi)) = elf(file, artifacts, binaries) else {
                continue;
            };
            if artifact.format != (Format::Elf { kind: ElfType::Dyn }) {
                continue;
            }
            if let Some(soname) = &elf.soname {
                let providers = sonames.entry(soname).or_default();
                if !providers.contains(&(slice.arch, abi)) {
                    providers.push((slice.arch, abi));
                }
            }
        }
        Self {
            candidates,
            sonames,
        }
    }

    pub fn source(
        &self,
        requester: &InstanceId,
        arch: Arch,
        abi: &ElfAbi,
        needed: &UntrustedText,
    ) -> NameSource {
        if self.candidates.contains(&(requester, needed)) {
            NameSource::Candidate
        } else if self
            .sonames
            .get(needed)
            .is_some_and(|providers| providers.contains(&(arch, abi)))
        {
            NameSource::ScannedSoname
        } else if HOST_LIBRARIES
            .iter()
            .any(|name| name.as_bytes() == needed.as_bytes())
        {
            NameSource::Host
        } else {
            NameSource::Missing
        }
    }
}
