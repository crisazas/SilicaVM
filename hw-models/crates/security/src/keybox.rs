// SPDX-License-Identifier: GPL-3.0-only

//! Zero-dependency Android Attestation `keybox.xml` parser for runtime loading.
//!
//! Parses standard `<AndroidAttestation><Keybox><Key algorithm="ecdsa|rsa">...`
//! documents supplied locally by the user under gitignored `keyboxes/`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyboxAlgorithm {
    Ecdsa,
    Rsa,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyboxEntry {
    pub algorithm: KeyboxAlgorithm,
    pub private_key_pem: String,
    pub certificate_chain_pem: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKeybox {
    pub device_id: String,
    pub keys: Vec<KeyboxEntry>,
}

impl ParsedKeybox {
    /// Parse a standard Android KeyMint/StrongBox XML keybox from text.
    pub fn parse_xml(xml: &str) -> Result<Self, String> {
        let device_id = extract_attr(xml, "<Keybox", "DeviceID").unwrap_or_default();
        let mut keys = Vec::new();
        let mut cursor = 0usize;

        while let Some(rel_start) = xml[cursor..].find("<Key ") {
            let key_start = cursor + rel_start;
            let Some(rel_end) = xml[key_start..].find("</Key>") else {
                return Err("unclosed <Key> element in keybox XML".to_string());
            };
            let block = &xml[key_start..key_start + rel_end + "</Key>".len()];
            cursor = key_start + rel_end + "</Key>".len();

            let algo_str = extract_attr(block, "<Key", "algorithm")
                .ok_or_else(|| "missing algorithm attribute on <Key>".to_string())?;
            let algorithm = match algo_str.to_ascii_lowercase().as_str() {
                "ecdsa" => KeyboxAlgorithm::Ecdsa,
                "rsa" => KeyboxAlgorithm::Rsa,
                other => return Err(format!("unsupported keybox algorithm '{other}'")),
            };

            let private_key_pem = extract_tag_inner(block, "PrivateKey")
                .ok_or_else(|| format!("missing <PrivateKey> for {algo_str}"))?
                .trim()
                .to_string();

            let mut certs = Vec::new();
            let mut cpos = 0usize;
            while let Some(cs) = block[cpos..].find("<Certificate") {
                let start = cpos + cs;
                let after = block.as_bytes().get(start + "<Certificate".len()).copied();
                if !matches!(after, Some(b' ') | Some(b'>')) {
                    cpos = start + "<Certificate".len();
                    continue;
                }
                let Some(gt) = block[start..].find('>') else {
                    break;
                };
                let body_start = start + gt + 1;
                let Some(ce) = block[body_start..].find("</Certificate>") else {
                    return Err("unclosed <Certificate> element in keybox XML".to_string());
                };
                certs.push(block[body_start..body_start + ce].trim().to_string());
                cpos = body_start + ce + "</Certificate>".len();
            }

            if certs.is_empty() {
                return Err(format!("keybox {algo_str} entry has no certificates"));
            }

            keys.push(KeyboxEntry {
                algorithm,
                private_key_pem,
                certificate_chain_pem: certs,
            });
        }

        if keys.is_empty() {
            return Err("no <Key> entries found in keybox XML".to_string());
        }

        Ok(Self { device_id, keys })
    }

    pub fn entry_for(&self, algo: KeyboxAlgorithm) -> Option<&KeyboxEntry> {
        self.keys.iter().find(|k| k.algorithm == algo)
    }
}

fn extract_attr(haystack: &str, tag_prefix: &str, attr_name: &str) -> Option<String> {
    let start = haystack.find(tag_prefix)?;
    let end = haystack[start..].find('>')? + start;
    let tag = &haystack[start..end];
    let needle = format!("{attr_name}=\"");
    let astart = tag.find(&needle)? + needle.len();
    let aend = tag[astart..].find('"')? + astart;
    Some(tag[astart..aend].to_string())
}

fn extract_tag_inner<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = block.find(&open)?;
    let gt = block[start..].find('>')? + start + 1;
    let end = block[gt..].find(&close)? + gt;
    Some(&block[gt..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_keybox_xml() {
        let sample = r#"
        <AndroidAttestation>
          <NumberOfKeyboxes>1</NumberOfKeyboxes>
          <Keybox DeviceID="TEST-DEV-01">
            <Key algorithm="ecdsa">
              <PrivateKey format="pem">-----BEGIN EC PRIVATE KEY-----
SYNTHETIC_TEST_KEY
-----END EC PRIVATE KEY-----</PrivateKey>
              <CertificateChain>
                <NumberOfCertificates>2</NumberOfCertificates>
                <Certificate format="pem">-----BEGIN CERTIFICATE-----
CERT_LEAF_TEST
-----END CERTIFICATE-----</Certificate>
                <Certificate format="pem">-----BEGIN CERTIFICATE-----
CERT_ROOT_TEST
-----END CERTIFICATE-----</Certificate>
              </CertificateChain>
            </Key>
          </Keybox>
        </AndroidAttestation>
        "#;

        let parsed = ParsedKeybox::parse_xml(sample).expect("parse synthetic keybox");
        assert_eq!(parsed.device_id, "TEST-DEV-01");
        let ec = parsed.entry_for(KeyboxAlgorithm::Ecdsa).unwrap();
        assert_eq!(ec.certificate_chain_pem.len(), 2);
        assert!(ec.private_key_pem.contains("SYNTHETIC_TEST_KEY"));
    }
}
