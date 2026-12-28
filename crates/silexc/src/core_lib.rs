use super::{BuildPolicy, DiagBag, Module, SourceMap, TypedProgram};
use std::collections::BTreeSet;

pub(super) const LIBRARY: &[(&str, &str)] = &[
    ("std.crypto.hash", include_str!("../std/crypto/hash.sx")),
    ("std.crypto.hkdf", include_str!("../std/crypto/hkdf.sx")),
    ("std.crypto.aead", include_str!("../std/crypto/aead.sx")),
    ("std.crypto.x25519", include_str!("../std/crypto/x25519.sx")),
    (
        "std.crypto.ed25519",
        include_str!("../std/crypto/ed25519.sx"),
    ),
    ("std.crypto.ecdsa", include_str!("../std/crypto/ecdsa.sx")),
    ("std.crypto.rsa", include_str!("../std/crypto/rsa.sx")),
    ("std.crypto.x509", include_str!("../std/crypto/x509.sx")),
    ("std.tee", include_str!("../std/tee.sx")),
    ("std.tls", include_str!("../std/tls.sx")),
    ("std.collections", include_str!("../std/collections.sx")),
    ("std.io", include_str!("../std/io.sx")),
    ("std.json", include_str!("../std/json.sx")),
    ("std.cbor", include_str!("../std/cbor.sx")),
    ("std.http", include_str!("../std/http.sx")),
    ("core.codec", include_str!("../core/codec.sx")),
    ("core.ring", include_str!("../core/ring.sx")),
    ("core.collections", include_str!("../core/collections.sx")),
    ("core.sync", include_str!("../core/sync.sx")),
    ("core.virtq", include_str!("../core/virtq.sx")),
    ("core.dma_ring", include_str!("../core/dma_ring.sx")),
    ("core.dma_mpsc", include_str!("../core/dma_mpsc.sx")),
    ("core.bytes", include_str!("../core/bytes.sx")),
    ("core.tee", include_str!("../core/tee.sx")),
    ("core.hash", include_str!("../core/hash.sx")),
];

pub fn check(
    users: &[(String, Module)],
    policy: BuildPolicy,
    tests: bool,
    inspect: bool,
    layout: silex_ast::TargetLayout,
    sources: &mut SourceMap,
    d: &mut DiagBag,
) -> Option<(Vec<TypedProgram>, super::inspect::InspectInfo)> {
    let mut pending = BTreeSet::new();
    let mut loaded = BTreeSet::new();
    let mut embedded = Vec::new();
    let imports = |m: &Module| {
        m.imports
            .iter()
            .filter_map(|i| {
                LIBRARY.iter().position(|(name, _)| {
                    name.split('.').eq(i.path.iter().map(|p| p.name.as_str()))
                })
            })
            .collect::<Vec<_>>()
    };
    for (_, m) in users {
        pending.extend(imports(m));
    }
    while let Some(i) = pending.pop_first() {
        if !loaded.insert(i) {
            continue;
        }
        let (name, source) = LIBRARY[i];
        let id = sources.add_file(format!("<{name}>"), source.to_owned());
        let m = silex_parser::parse_module(id, source, d)?;
        pending.extend(imports(&m));
        embedded.push(m);
    }
    let programs =
        silex_typeck::check_package_with_core(users, &embedded, policy, tests, layout, d)?;
    let info = if inspect {
        super::inspect::InspectInfo::capture(
            users.iter().map(|(_, m)| m).chain(&embedded),
            &programs,
            sources,
        )
    } else {
        super::inspect::InspectInfo::default()
    };
    Some((programs, info))
}
