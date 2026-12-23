//! SARIF 2.1.0, the format that GitHub code scanning reads.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use serde_json::{Value, json};

use crate::scan::{Finding, REDACTED_PATH};

const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// GitHub shows 7 to 8.9 as high and 4 to 6.9 as medium.
const SECRET_SEVERITY: &str = "8.0";
const PERSONAL_DATA_SEVERITY: &str = "5.0";
/// Stands in for a path that must not be shown: a result needs a file.
const REDACTED_URI: &str = "path-redacted";

/// The findings of a scan of `root`, as the text of a SARIF file. Paths are
/// relative to the directory the scan was started from.
pub fn report(findings: &[Finding], root: &Path) -> String {
    let prefix = prefix(root);
    let rules: BTreeMap<String, Value> = findings
        .iter()
        .map(|finding| (rule_id(finding), rule(finding)))
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|finding| result(finding, &prefix))
        .collect();
    let log = json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": env!("CARGO_PKG_REPOSITORY"),
                "rules": rules.into_values().collect::<Vec<_>>(),
            }},
            "results": results,
        }],
    });
    log.to_string()
}

fn rule_id(finding: &Finding) -> String {
    match &finding.rule {
        Some(rule) => format!("{}/{rule}", finding.layer),
        None => finding.layer.clone(),
    }
}

fn describe(finding: &Finding) -> String {
    match (finding.layer.as_str(), &finding.rule) {
        ("secret", Some(rule)) => format!("Possible secret ({rule})"),
        ("denylist", _) => "A name or word on the denylist".to_owned(),
        ("email", _) => "Email address".to_owned(),
        ("phone", _) => "Phone number".to_owned(),
        ("ipv4" | "ipv6", _) => "Public IP address".to_owned(),
        ("mac", _) => "MAC address".to_owned(),
        ("numeric-id", _) => "Long number that may identify someone or something".to_owned(),
        ("url", _) => "Private link".to_owned(),
        ("file", _) => "File that should not be published".to_owned(),
        (layer, _) => format!("Matches the pattern {layer}"),
    }
}

fn rule(finding: &Finding) -> Value {
    let severity = if finding.layer == "secret" {
        SECRET_SEVERITY
    } else {
        PERSONAL_DATA_SEVERITY
    };
    json!({
        "id": rule_id(finding),
        "shortDescription": { "text": describe(finding) },
        "helpUri": env!("CARGO_PKG_REPOSITORY"),
        "properties": { "security-severity": severity, "tags": ["security"] },
    })
}

fn result(finding: &Finding, prefix: &str) -> Value {
    let uri = if finding.file == REDACTED_PATH {
        REDACTED_URI.to_owned()
    } else {
        encode(&format!("{prefix}{}", finding.file))
    };
    json!({
        "ruleId": rule_id(finding),
        "level": "error",
        "message": { "text": describe(finding) },
        "locations": [{ "physicalLocation": {
            "artifactLocation": { "uri": uri },
            // Line 0 is the file itself, and SARIF counts from 1.
            "region": { "startLine": finding.line.max(1) },
        }}],
    })
}

/// The scanned directory in front of each path. Empty for the current
/// directory, and for one outside it, which no repository path can name.
fn prefix(root: &Path) -> String {
    let mut prefix = String::new();
    for part in root.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) => {
                prefix.push_str(&name.to_string_lossy());
                prefix.push('/');
            }
            _ => return String::new(),
        }
    }
    prefix
}

fn encode(path: &str) -> String {
    let mut uri = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(file: &str, line: usize, layer: &str, rule: Option<&str>) -> Finding {
        Finding {
            file: file.to_owned(),
            line,
            layer: layer.to_owned(),
            rule: rule.map(str::to_owned),
        }
    }

    fn parsed(findings: &[Finding], root: &str) -> Value {
        serde_json::from_str(&report(findings, Path::new(root))).unwrap()
    }

    #[test]
    fn each_finding_is_a_result_with_a_listed_rule() {
        let findings = [
            finding("a b.txt", 3, "secret", Some("aws-access-token")),
            finding("c.txt", 4, "secret", Some("aws-access-token")),
            finding("d.png", 0, "file", None),
        ];
        let run = &parsed(&findings, "./docs")["runs"][0];
        let ids: Vec<&str> = run["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["file", "secret/aws-access-token"]);
        let place = |at: usize| &run["results"][at]["locations"][0]["physicalLocation"];
        assert_eq!(place(0)["artifactLocation"]["uri"], "docs/a%20b.txt");
        assert_eq!(place(0)["region"]["startLine"], 3);
        assert_eq!(place(2)["region"]["startLine"], 1);
    }

    #[test]
    fn a_path_on_the_denylist_stays_hidden() {
        let run = parsed(&[finding(REDACTED_PATH, 0, "denylist", None)], ".");
        let location = &run["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], REDACTED_URI);
    }

    #[test]
    fn a_clean_scan_has_an_empty_list_of_results() {
        assert_eq!(parsed(&[], ".")["runs"][0]["results"], json!([]));
    }
}
