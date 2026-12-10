//! The hybrid authorities, and the two-pass signing a hybrid certificate
//! takes: the alternative signature covers the certificate without its own
//! extension and without the classical `signature` field, so the
//! certificate is signed once to learn those bytes, alternative-signed, then
//! signed again with the alternative signature in place. The classical
//! signature covers all three extensions, as ITU-T X.509 (10/2019) clause
//! 7.2.2 says.

use super::{Authority, Issued, authority_params, leaf_params};
use crate::x509::der;
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
use rcgen::{Certificate, CertificateParams, CustomExtension, Issuer, KeyPair};
use rustls_pki_types::alg_id;

const SUBJECT_ALT_PUBLIC_KEY_INFO: &[u64] = &[2, 5, 29, 72];
const ALT_SIGNATURE_ALGORITHM: &[u64] = &[2, 5, 29, 73];
const ALT_SIGNATURE_VALUE: &[u64] = &[2, 5, 29, 74];

impl Authority {
    /// A hybrid root: self-signed classically and alternative-signed by its
    /// own ML-DSA-65 key, which it carries in `subjectAltPublicKeyInfo`.
    ///
    /// # Panics
    ///
    /// Key generation or signing fails.
    #[must_use]
    pub fn hybrid_root(name: &str) -> Self {
        let key = KeyPair::generate().expect("a key pair should generate");
        let alt =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("an ML-DSA key should generate");
        let params = authority_params(name);
        let certificate = sign(params.clone(), &key, &alt, &alt, &|params, key| {
            params
                .self_signed(key)
                .expect("the root should sign itself")
        });

        Self {
            certificate,
            issuer: Issuer::new(params, key),
            root: true,
            above: Vec::new(),
            alt: Some(alt),
        }
    }

    /// A hybrid intermediate this hybrid authority signs both ways.
    ///
    /// # Panics
    ///
    /// This authority is not hybrid, or key generation or signing fails.
    #[must_use]
    pub fn hybrid_intermediate(&self, name: &str) -> Self {
        let key = KeyPair::generate().expect("a key pair should generate");
        let alt =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("an ML-DSA key should generate");
        let signer = self
            .alt
            .as_ref()
            .expect("an authority signing a hybrid intermediate should be hybrid");
        let params = authority_params(name);
        let certificate = sign(params.clone(), &key, &alt, signer, &|params, key| {
            params
                .signed_by(key, &self.issuer)
                .expect("the authority should sign the intermediate")
        });

        Self {
            certificate,
            issuer: Issuer::new(params, key),
            root: false,
            above: self.chain_above(),
            alt: Some(alt),
        }
    }

    /// A leaf this authority signs classically whose alternative signature
    /// is another hybrid authority's: a forgery, for a test to refuse.
    ///
    /// # Panics
    ///
    /// The other authority is not hybrid, or key generation or signing fails.
    #[must_use]
    pub fn issue_alt_signed_by(
        &self,
        alt_signer: &Self,
        common_name: &str,
        not_before: i64,
        not_after: i64,
    ) -> Issued {
        let key = KeyPair::generate().expect("a key pair should generate");
        let params = leaf_params(common_name, not_before, not_after);
        let certificate = self.sign_leaf_by(params.clone(), &key, alt_signer);
        self.issued(&certificate, &params, key)
    }

    /// The leaf signed by this authority, classically, and alternative-signed
    /// by `signer`.
    pub(super) fn sign_leaf_by(
        &self,
        params: CertificateParams,
        key: &KeyPair,
        signer: &Self,
    ) -> Certificate {
        let alt =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("an ML-DSA key should generate");
        let by = signer
            .alt
            .as_ref()
            .expect("the authority alternative-signing a leaf should be hybrid");
        sign(params, key, &alt, by, &|params, key| {
            self.classical(&params, key)
        })
    }
}

fn sign(
    mut params: CertificateParams,
    key: &KeyPair,
    own_alt: &PqdsaKeyPair,
    alt_signer: &PqdsaKeyPair,
    classical: &dyn Fn(CertificateParams, &KeyPair) -> Certificate,
) -> Certificate {
    let public: PublicKeyX509Der<'_> = own_alt
        .public_key()
        .as_der()
        .expect("the ML-DSA public key should encode as an SPKI");
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            SUBJECT_ALT_PUBLIC_KEY_INFO,
            public.as_ref().to_vec(),
        ));
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            ALT_SIGNATURE_ALGORITHM,
            asn1::tlv(0x30, alg_id::ML_DSA_65.as_ref()),
        ));

    let draft = classical(params.clone(), key);
    let signed = der::pre_tbs(draft.der()).expect("the draft's pre-TBS should be made");
    let mut signature = vec![0u8; 8_192];
    let length = alt_signer
        .sign(&signed, &mut signature)
        .expect("the ML-DSA key should sign the pre-TBS");

    // A BIT STRING's contents: no unused bits, then the signature.
    signature.truncate(length);
    let mut bits = Vec::with_capacity(signature.len().saturating_add(1));
    bits.push(0);
    bits.extend_from_slice(&signature);
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            ALT_SIGNATURE_VALUE,
            asn1::tlv(0x03, &bits),
        ));

    classical(params, key)
}
