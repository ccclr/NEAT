use anyhow::Result;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use lyquor_primitives::NodeID;

/// Generate a deterministic node CA certificate from a seed and network domain.
pub fn generate_node_ca_cert<'a>(
    seed: &'a [u8], network_domain: &str,
) -> Result<(NodeID, rcgen::Certificate, rcgen::Issuer<'a, rcgen::KeyPair>)> {
    const CA_INDEXES: &[u32] = &[44, 597867, 0, 0];

    let (key_pair, node_id) = {
        let signing_key = SigningKey::from_bytes(&slip10_ed25519::derive_ed25519_private_key(seed, CA_INDEXES));
        let key_pem = signing_key.to_pkcs8_pem(Default::default())?;
        (
            rcgen::KeyPair::from_pem(key_pem.as_str())?,
            NodeID::from(signing_key.verifying_key().to_bytes()),
        )
    };
    tracing::info!("Node ID: {}", node_id.as_dns_label());

    let mut params = rcgen::CertificateParams::default();

    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!("{}.{}", node_id.as_dns_label(), network_domain),
    );
    // SVID signing certificate: carries the bare trust domain ID (no path) per X509-SVID §3.2.
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(crate::trust_domain_id(network_domain))
            .map_err(|e| anyhow::anyhow!("trust domain ID is not a valid IA5 string: {e}"))?,
    ));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
    ];
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

    let issuer = rcgen::Issuer::new(params.clone(), key_pair);
    let cert = params.self_signed(issuer.key())?;

    Ok((node_id, cert, issuer))
}

/// Generate a leaf node certificate (an X509-SVID) signed by the node CA issuer.
pub fn generate_node_cert(
    node_id: &NodeID, node_ca: &rcgen::Issuer<rcgen::KeyPair>, network_domain: &str,
) -> Result<rcgen::CertifiedKey<rcgen::KeyPair>> {
    let node_kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let mut params = rcgen::CertificateParams::new(vec![format!("*.{}.{}", node_id.as_dns_label(), network_domain)])?;
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(365);
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!("{}.{}", node_id.as_dns_label(), network_domain),
    );
    // X509-SVID leaf: exactly one URI SAN holding the node SPIFFE ID, basicConstraints CA=false,
    // and digitalSignature-only key usage. DNS SANs may coexist with the URI SAN per spec §2.
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(crate::node_spiffe_id(node_id, network_domain))
            .map_err(|e| anyhow::anyhow!("node SPIFFE ID is not a valid IA5 string: {e}"))?,
    ));
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];

    let cert = params.signed_by(&node_kp, node_ca)?;

    Ok(rcgen::CertifiedKey {
        cert,
        signing_key: node_kp,
    })
}

/// Generate a single-node TLS config from a deterministic seed.
pub fn single_node_config_with_seed(seed: &[u8; 32], network_domain: &str) -> (NodeID, crate::TlsConfig) {
    let (node_id, node_ca, issuer) = generate_node_ca_cert(seed, network_domain).unwrap();
    let node_cert = generate_node_cert(&node_id, &issuer, network_domain).unwrap();

    // Standard TLS chain: [leaf, ca], but override the oracle signing key so it
    // matches the CA/NodeID Ed25519 key derived from the deterministic seed.
    let config = crate::TlsConfig::from_pem(
        format!("{}{}", node_cert.cert.pem(), node_ca.pem()).as_bytes(),
        node_cert.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap()
    .with_signing_key(SigningKey::from_bytes(&slip10_ed25519::derive_ed25519_private_key(
        seed,
        &[44, 597867, 0, 0],
    )));
    (node_id, config)
}

/// Generate a devnet test TLS config from a compact seed byte.
#[cfg(any(test, feature = "test-utils"))]
pub fn test_config(seed: u8) -> (NodeID, crate::TlsConfig) {
    let mut seed_bytes = [0u8; 32];
    seed_bytes[31] = seed;
    single_node_config_with_seed(&seed_bytes, "dev.lyquor.net")
}
