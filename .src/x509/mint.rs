//! Certificates minted for tests: a root, an intermediate, a leaf, a CRL.
//!
//! Behind the `mint` feature, which a technology turns on in its
//! dev-dependencies and nothing turns on in a build. The technologies that
//! verify chains each need a chain to verify, and a chain minted here is one
//! they all read the same way (ADR-0044). Every key is fresh per authority,
//! so no test fixture is a secret anyone holds.

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, OtherNameValue,
    RevokedCertParams, SanType, SerialNumber,
};
use std::fmt;
use time::OffsetDateTime;

#[cfg(feature = "x509-alt")]
use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};

/// An authority that issues: a root, or an intermediate beneath one.
pub struct Authority {
    certificate: Certificate,
    /// The name, key identifier and usages a certificate this authority
    /// signs names it by, and the key it signs with.
    issuer: Issuer<'static, KeyPair>,
    /// Whether this is a root: self-signed, held as an anchor, and never
    /// part of what a peer sends.
    root: bool,
    /// The intermediates above this one, nearest first, as PEM; a root has
    /// none. What an issued leaf carries after itself.
    above: Vec<String>,
    /// The ML-DSA key a hybrid authority signs alternative signatures with.
    #[cfg(feature = "x509-alt")]
    alt: Option<PqdsaKeyPair>,
}

/// An authority by whether it is a root and how many intermediates are
/// above it: never its keys.
impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority")
            .field("root", &self.root)
            .field("above", &self.above.len())
            .finish_non_exhaustive()
    }
}

/// A certificate an authority issued, and the key it was issued for.
pub struct Issued {
    /// The chain as a transport reports it: the leaf, then the
    /// intermediates, never the root.
    pub pem: String,
    /// The serial, for a CRL to name.
    pub serial: SerialNumber,
    /// The leaf's own key, which only its holder signs with
    /// (`possessing.rs`).
    key: KeyPair,
}

/// The chain and its serial: never the leaf's key.
impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued")
            .field("pem", &self.pem)
            .field("serial", &self.serial)
            .finish_non_exhaustive()
    }
}

mod possessing;
pub use possessing::{content_digest, signed_attributes};

impl Authority {
    /// A self-signed root named `name`, `O=Party X`.
    ///
    /// # Panics
    ///
    /// Key generation or signing fails, which a test should hear about.
    #[must_use]
    pub fn root(name: &str) -> Self {
        let key = KeyPair::generate().expect("a key pair should generate");
        let params = authority_params(name);
        let certificate = params
            .self_signed(&key)
            .expect("the root should sign itself");

        Self {
            certificate,
            issuer: Issuer::new(params, key),
            root: true,
            above: Vec::new(),
            #[cfg(feature = "x509-alt")]
            alt: None,
        }
    }

    /// An intermediate this authority signs.
    ///
    /// # Panics
    ///
    /// Key generation or signing fails.
    #[must_use]
    pub fn intermediate(&self, name: &str) -> Self {
        self.intermediate_with(authority_params(name))
    }

    /// An intermediate this authority signs, valid until `not_after`, in
    /// seconds since the Unix epoch.
    ///
    /// # Panics
    ///
    /// Key generation or signing fails.
    #[must_use]
    pub fn intermediate_ending(&self, name: &str, not_after: i64) -> Self {
        let mut params = authority_params(name);
        params.not_after = instant(not_after);
        self.intermediate_with(params)
    }

    fn intermediate_with(&self, params: CertificateParams) -> Self {
        let key = KeyPair::generate().expect("a key pair should generate");
        let certificate = params
            .signed_by(&key, &self.issuer)
            .expect("the authority should sign the intermediate");

        Self {
            certificate,
            issuer: Issuer::new(params, key),
            root: false,
            above: self.chain_above(),
            #[cfg(feature = "x509-alt")]
            alt: None,
        }
    }

    /// What an intermediate this authority signs carries above itself:
    /// this authority, then the intermediates above it. A root above is not
    /// part of what a peer sends; an intermediate is.
    fn chain_above(&self) -> Vec<String> {
        if self.root {
            return Vec::new();
        }
        let mut above = Vec::with_capacity(1 + self.above.len());
        above.push(self.certificate.pem());
        above.extend(self.above.iter().cloned());
        above
    }

    /// A leaf for a client, `CN=<common_name>,O=Party X`, with the common
    /// name as its one DNS name, valid between the two instants in seconds
    /// since the Unix epoch.
    ///
    /// # Panics
    ///
    /// Key generation or signing fails.
    #[must_use]
    pub fn issue(&self, common_name: &str, not_before: i64, not_after: i64) -> Issued {
        let key = KeyPair::generate().expect("a key pair should generate");
        let params = leaf_params(common_name, not_before, not_after);
        let certificate = self.sign_leaf(&params, &key);
        self.issued(&certificate, &params, key)
    }

    /// A leaf as [`Authority::issue`] makes it, carrying a user principal
    /// name the way a smart-card certificate does: a subjectAltName otherName
    /// under Microsoft's UPN object identifier (ADR-0054).
    ///
    /// # Panics
    ///
    /// Key generation or signing fails.
    #[must_use]
    pub fn issue_for_user(
        &self,
        common_name: &str,
        principal: &str,
        not_before: i64,
        not_after: i64,
    ) -> Issued {
        let key = KeyPair::generate().expect("a key pair should generate");
        let mut params = leaf_params(common_name, not_before, not_after);
        params.subject_alt_names.push(SanType::OtherName((
            vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 3],
            OtherNameValue::Utf8String(principal.to_string()),
        )));
        let certificate = self.sign_leaf(&params, &key);
        self.issued(&certificate, &params, key)
    }

    /// The leaf `certificate`, issued with `params` for `key`, as a
    /// transport reports its chain: the leaf, this authority where it is an
    /// intermediate, then the intermediates above.
    fn issued(
        &self,
        certificate: &Certificate,
        params: &CertificateParams,
        key: KeyPair,
    ) -> Issued {
        let mut pem = certificate.pem();
        pem.push_str(&self.certificate_pem_if_intermediate());
        for parent in &self.above {
            pem.push_str(parent);
        }
        let serial = params
            .serial_number
            .clone()
            .expect("a leaf's params should carry a serial");
        Issued { pem, serial, key }
    }

    /// This authority's certificate as PEM: what a node holds as an anchor.
    #[must_use]
    pub fn pem(&self) -> String {
        self.certificate.pem()
    }

    /// A CRL this authority signs, naming the issued certificates given,
    /// dated `now` and good for a day.
    ///
    /// # Panics
    ///
    /// Signing fails.
    #[must_use]
    pub fn crl(&self, revoked: &[&Issued], now: i64) -> String {
        let params = CertificateRevocationListParams {
            this_update: instant(now),
            next_update: instant(now + 86_400),
            crl_number: fresh_serial(),
            issuing_distribution_point: None,
            revoked_certs: revoked
                .iter()
                .map(|issued| RevokedCertParams {
                    serial_number: issued.serial.clone(),
                    revocation_time: instant(now - 1),
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        };

        params
            .signed_by(&self.issuer)
            .expect("the authority should sign the list")
            .pem()
            .expect("the list should encode as PEM")
    }

    /// An intermediate rides in the chain a leaf sends; a root does not.
    fn certificate_pem_if_intermediate(&self) -> String {
        if self.root {
            String::new()
        } else {
            self.certificate.pem()
        }
    }
}

impl Authority {
    /// The leaf signed by this authority, classically, and alternative-signed
    /// by it as well where it is hybrid.
    fn sign_leaf(&self, params: &CertificateParams, key: &KeyPair) -> Certificate {
        cfg_select! {
            feature = "x509-alt" => {
                if self.alt.is_some() {
                    self.sign_leaf_by(params.clone(), key, self)
                } else {
                    self.classical(params, key)
                }
            }
            _ => self.classical(params, key),
        }
    }

    /// The leaf signed by this authority, classically.
    fn classical(&self, params: &CertificateParams, key: &KeyPair) -> Certificate {
        params
            .signed_by(key, &self.issuer)
            .expect("the authority should sign the leaf")
    }
}

#[cfg(feature = "x509-alt")]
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
        let certificate = hybrid::sign(params.clone(), &key, &alt, &alt, &|params, key| {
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
        let certificate = hybrid::sign(params.clone(), &key, &alt, signer, &|params, key| {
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
    fn sign_leaf_by(&self, params: CertificateParams, key: &KeyPair, signer: &Self) -> Certificate {
        let alt =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("an ML-DSA key should generate");
        let by = signer
            .alt
            .as_ref()
            .expect("the authority alternative-signing a leaf should be hybrid");
        hybrid::sign(params, key, &alt, by, &|params, key| {
            self.classical(&params, key)
        })
    }
}

#[cfg(feature = "x509-alt")]
mod hybrid;

fn authority_params(name: &str) -> CertificateParams {
    let mut params =
        CertificateParams::new(Vec::<String>::new()).expect("an authority's params should be made");
    params.distinguished_name.push(DnType::CommonName, name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Party X");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.serial_number = Some(fresh_serial());
    params
}

fn leaf_params(common_name: &str, not_before: i64, not_after: i64) -> CertificateParams {
    let mut params = CertificateParams::new(vec![common_name.to_string()])
        .expect("a leaf's params should be made for its common name");
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Party X");
    params.not_before = instant(not_before);
    params.not_after = instant(not_after);
    params.serial_number = Some(fresh_serial());
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params
}

fn instant(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).expect("the seconds should be an instant")
}

/// A serial no two certificates share within a process.
fn fresh_serial() -> SerialNumber {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(1);
    let number = NEXT.fetch_add(1, Ordering::Relaxed);

    SerialNumber::from_slice(&number.to_be_bytes())
}
