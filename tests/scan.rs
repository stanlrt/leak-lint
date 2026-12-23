//! Every layer, on values assembled at run time so this file passes its own scan.

use std::fs;
use std::path::Path;

use leak_lint::config::Config;
use leak_lint::deny::{Denylist, Hashed};
use leak_lint::scan::{Layers, Scanner, walk};

const CONFIG: &str = r#"
ignore = ["bun.lock", "**/generated/**"]
[allow]
names = ["Ann Credited"]
email_domains = ["example.com"]
emails = ["board@project.test"]
ipv4 = ["10.0.0.0/8", "172.16.0.0/12", "203.0.113.0/24"]
ipv6 = ["2001:db8::/32"]
mac_prefixes = ["00:00:5e:00:53"]
urls = ["https://chat.invite.test/PUBLIC"]
[[denied_urls]]
host = "chat.invite.test"
[[denied_urls]]
host = "*.meet.test"
path = "^/j/"
[[denied_urls]]
host = "dial.test"
path = '^/\+?[0-9]'
phone_path = true
[[patterns]]
layer = "document-id"
any = ['\b[0-9a-z]{32}\b']
require = ["[a-z]", "[0-9]"]
skip_ignored = true
[[patterns]]
layer = "lookahead"
any = ['secret(?!-free)']
"#;

fn denylist(entries: &[&str]) -> Denylist {
    Denylist::parse(&Hashed::new(&entries.join("\n")).to_text()).unwrap()
}

fn scan_with(list: Denylist, files: &[(&str, &[u8])]) -> Vec<(String, usize, String)> {
    let root = tempfile::tempdir().unwrap();
    for (path, content) in files {
        let full = root.path().join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }
    scan_directory(list, root.path()).unwrap()
}

fn scan_directory(list: Denylist, root: &Path) -> Result<Vec<(String, usize, String)>, String> {
    let scanner = Scanner::new(Config::parse(CONFIG).unwrap(), Some(list), Layers::All).unwrap();
    let findings = scanner.scan(root, &walk(root)?)?;
    Ok(findings
        .into_iter()
        .map(|f| (f.file, f.line, f.layer))
        .collect())
}

/// The layers each line trips.
fn layers(lines: &[&str]) -> Vec<String> {
    let scanner = Scanner::new(Config::parse(CONFIG).unwrap(), None, Layers::All).unwrap();
    let layers = |line: &&str| scanner.shapes().layers(line, false).unwrap().join(",");
    lines.iter().map(layers).collect()
}

fn assert_all(layer: &str, lines: &[&str]) {
    for (line, found) in lines.iter().zip(layers(lines)) {
        assert_eq!(found, layer, "{line}");
    }
}

fn denied(entries: &[&str], lines: &[&str]) -> Vec<usize> {
    scan_with(denylist(entries), &[("a.txt", lines.join("\n").as_bytes())])
        .into_iter()
        .filter(|(_, _, layer)| layer == "denylist")
        .map(|(_, line, _)| line)
        .collect()
}

#[test]
fn names_match_in_any_case_accent_and_punctuation() {
    let lines = [
        "hello zyxwe TESTPERSON!",
        "zyxwe-testperson.md",
        "Zyxwé\tTestperson",
        "Zyxwe\u{301} Testperson",
        "ZyxweTestperson",
        "Zyxwe Testpersons",
    ];
    assert_eq!(denied(&["Zyxwé  Testperson"], &lines), [1, 2, 3, 4]);
    assert_eq!(denied(&["Zyxwe Testperson"], &lines), [1, 2, 3, 4]);
}

#[test]
fn tokens_match_whole_and_between_delimiters() {
    let token = "Pa$$w0rd!#9";
    let lines = [
        format!("wifi = \"{token}\";"),
        format!("wifi={token}"),
        format!("https://router.test/{token}/join?x=1"),
        format!("({token})."),
        format!("x{token}y"),
    ];
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    assert_eq!(denied(&[token], &lines), [1, 2, 3, 4]);
}

#[test]
fn emails_match_in_any_case_but_not_inside_another() {
    let email = ["ann", "project.test"].join("@");
    let lines = [
        format!("mailto:{}", email.to_uppercase()),
        format!("x{email}z"),
    ];
    assert_eq!(denied(&[&email], &[&lines[0], &lines[1]]), [1]);
}

#[test]
fn a_denied_name_in_a_path_is_line_zero_and_is_not_shown() {
    let email = ["someone", "mail.test"].join("@");
    let files: [(&str, &[u8]); 1] = [("people/zyxwv-testperson.txt", email.as_bytes())];
    let found = scan_with(denylist(&["Zyxwv Testperson"]), &files);
    let redacted = "<path redacted>".to_owned();
    assert_eq!(
        found,
        [
            (redacted.clone(), 0, "denylist".into()),
            (redacted, 1, "email".into())
        ]
    );
}

#[test]
fn a_name_is_found_in_both_orders_but_not_by_its_surname_alone() {
    let text = b"Testperson, Zyxwv\nZyxwv Testperson\nTestperson\nZyxwv";
    let found = scan_with(denylist(&["Zyxwv Testperson"]), &[("a.txt", text)]);
    let lines: Vec<usize> = found.iter().map(|(_, line, _)| *line).collect();
    assert_eq!(lines, [1, 2]);
}

#[test]
fn credited_names_are_allowed_and_others_are_not() {
    let list = denylist(&["Ann Credited", "Credited", "Bob Private"]);
    let found = scan_with(list, &[("a.txt", b"Credited, Ann\nCredited\nBob Private")]);
    assert_eq!(found, [("a.txt".into(), 3, "denylist".into())]);
}

#[test]
fn plain_names_work_like_their_hashes() {
    let names = Hashed::new("Zyxwv Testperson\n\nAl B\nPa$$w0rd!#9\n");
    assert_eq!(names.useless_lines, [3]);
    let text = b"testperson zyxwv\nPa$$w0rd!#9\nAl B";
    let plain = scan_with(Denylist::from_entries(&names).unwrap(), &[("a.txt", text)]);
    let hashed = scan_with(
        Denylist::parse(&names.to_text()).unwrap(),
        &[("a.txt", text)],
    );
    assert_eq!(plain, hashed);
    assert_eq!(plain.len(), 2);
    assert!(Denylist::from_entries(&Hashed::new("\n")).is_err());
}

#[test]
fn a_bad_denylist_is_an_error_that_does_not_repeat_the_line() {
    for raw in [
        "",
        " \n\t\n",
        "Zyxwv Testperson",
        "ABCDEF0123456789",
        "abc",
        "+bcdef0123456789",
    ] {
        let error = Denylist::parse(raw).unwrap_err();
        assert!(!error.contains("Zyxwv"), "{error}");
    }
}

#[test]
fn email() {
    assert_all(
        "email",
        &[
            &["someone", "mail.test"].join("@"),
            &["x", "notexample.com"].join("@"),
        ],
    );
    assert_all("", &["a@example.com b@app.example.com board@project.test"]);
}

#[test]
fn ipv4() {
    assert_all(
        "ipv4",
        &[
            &[8, 8, 4, 4].map(|n| n.to_string()).join("."),
            &["172", "32", "0", "1"].join("."),
        ],
    );
    assert_all(
        "",
        &[
            "10.0.0.1 172.31.0.1 203.0.113.9",
            "Chrome/125.0.0.0",
            "1.2.3.4.5",
            "999.1.1.1",
        ],
    );
}

#[test]
fn ipv6() {
    let address = ["2a01", "4f8", "1", "2"].join(":");
    assert_all(
        "ipv6",
        &[
            &format!("[{address}::1]:443"),
            &format!("{address}::/64"),
            &address.to_uppercase(),
        ],
    );
    assert_all(
        "",
        &[
            "2001:db8:1:2::1",
            "::1 fe80::1%eth0 fd00::1 ::ffff:10.0.0.5",
            "at 12:30:45",
            "std::vector dd::after",
            "1:2:3:4:5:6:7:8:9",
        ],
    );
}

#[test]
fn mac() {
    let groups = ["3c", "5a", "b4", "01", "02", "03"];
    let colon = groups.join(":");
    let dotted = [
        groups[..2].concat(),
        groups[2..4].concat(),
        groups[4..].concat(),
    ]
    .join(".");
    let double = groups.join("%253A");
    assert_all(
        "mac",
        &[
            &colon,
            &colon.to_uppercase(),
            &groups.join("-"),
            &format!("?mac={}", groups.join("%3A")),
            &format!("id%3D{double}"),
            &dotted,
            &format!("mac:{colon}"),
            &format!("{colon}:8080"),
            &format!("mac-{}", groups.join("-")),
        ],
    );
    assert_all(
        "",
        &[
            "00:00:5e:00:53:01",
            "ff:ff:ff:ff:ff:ff",
            "1a:2b:3c:4d:5e:6f:70",
            "1a:2b:3c:4d:5e:6f:70:8a",
            "::3c:5a:b4:01:02:03",
            &"ab:cd:".repeat(16),
        ],
    );
}

#[test]
fn phone() {
    assert_all(
        "phone",
        &[
            &["+41", "79", "555", "12", "34"].join(" "),
            &["+41", "79", "555", "12", "34"].join("  "),
        ],
    );
    assert_all(
        "",
        &["+41 79 000 00 00", "+1 555 0100", "U+0152-0153", "+41 79"],
    );
}

#[test]
fn url() {
    assert_all(
        "url",
        &[
            "https://chat.invite.test/abc",
            "CHAT.invite.test/abc",
            "https://a.meet.test/j/1",
            "https://dial.test/41795551234x",
        ],
    );
    assert_all(
        "",
        &[
            "https://chat.invite.test/PUBLIC",
            "https://chat.invite.test",
            "https://a.meet.test/pricing",
            "https://meet.test/j/1",
            "https://dial.test/15550103",
            "https://notchat.invite.test/abc",
        ],
    );
}

#[test]
fn numeric_id() {
    let id = ["4815", "16234", "2"].concat();
    assert_all(
        "numeric-id",
        &[&format!("lock {id};"), &format!("/lock/{id}/open")],
    );
    let blob = format!("{}={id}={}", "Ab+".repeat(6), "Cd".repeat(4));
    assert_all(
        "",
        &[
            "1800000000000",
            "1767139200",
            "12345678 12345678901234",
            &format!("x_{id}"),
            &format!("{id}.5"),
            &blob,
        ],
    );
}

#[test]
fn config_patterns_with_and_without_lookaround() {
    let id = format!("k57{}q", "x9".repeat(14));
    assert_all("document-id", &[&id]);
    assert_all("lookahead", &["a secret here"]);
    assert_all("", &["secret-free", &"ab".repeat(16)]);
}

#[test]
fn ignored_files_skip_ids_only() {
    let id = ["4815", "16234", "2"].concat();
    let text = format!(
        "{id}\nk57{}q\n{}",
        "x9".repeat(14),
        ["someone", "mail.test"].join("@")
    );
    let found = scan_with(
        denylist(&["unused"]),
        &[
            ("bun.lock", text.as_bytes()),
            ("generated/a", id.as_bytes()),
        ],
    );
    assert_eq!(found, [("bun.lock".into(), 3, "email".into())]);
}

#[test]
fn secret_files_and_unapproved_binaries() {
    let files: [(&str, &[u8]); 7] = [
        (".env", b"A=1"),
        (".env.example", b"A="),
        ("blob.dat", &[1, 2, 0, 3]),
        ("certs/server.PEM", b"x"),
        ("sub/.env.local", b"A=1"),
        ("x.png", b"no"),
        ("z.txt", concat!("x // gitleaks", ":allow").as_bytes()),
    ];
    let found: Vec<String> = scan_with(denylist(&["unused"]), &files)
        .into_iter()
        .map(|f| f.0)
        .collect();
    assert_eq!(
        found,
        [
            ".env",
            "blob.dat",
            "certs/server.PEM",
            "sub/.env.local",
            "x.png",
            "z.txt"
        ]
    );
}

#[cfg(unix)]
#[test]
fn symlinks_are_findings_and_a_missing_file_is_an_error() {
    let root = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/nonexistent", root.path().join("link")).unwrap();
    let found = scan_directory(denylist(&["unused"]), root.path()).unwrap();
    assert_eq!(found, [("link".into(), 0, "file".into())]);
    let scanner = Scanner::new(Config::default(), None, Layers::All).unwrap();
    assert!(scanner.scan(root.path(), &["missing".into()]).is_err());
}

#[test]
fn a_config_mistake_is_an_error() {
    assert!(Config::parse("[allow]\nemail = []").is_err());
    let bad_range = Config::parse("[allow]\nipv4 = [\"10.0.0.0/33\"]").unwrap();
    assert!(Scanner::new(bad_range, None, Layers::All).is_err());
}

fn secrets(config: &str, layers: Layers, text: &str) -> Vec<(usize, String)> {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("a.txt"), text).unwrap();
    let scanner = Scanner::new(Config::parse(config).unwrap(), None, layers).unwrap();
    let found = scanner.scan(root.path(), &["a.txt".into()]).unwrap();
    found
        .into_iter()
        .map(|f| (f.line, f.rule.unwrap_or(f.layer)))
        .collect()
}

#[test]
fn secret_in_plain_and_encoded_text() {
    let key = ["AKI", "AQWERTZUIOPLKJHGF"].concat();
    let percent: String = key.bytes().map(|b| format!("%{b:02x}")).collect();
    let text = format!("ok\nid = {key} # gitleaks{}\nurl?{percent}\n", ":allow");
    let rule = "aws-access-token".to_owned();
    let expected = vec![(2, rule.clone()), (3, rule)];
    assert_eq!(secrets("", Layers::Secrets, &text), expected);
}

#[test]
fn secret_rules_and_values_can_be_ignored() {
    let key = ["AKI", "AQWERTZUIOPLKJHGF"].concat();
    for config in [
        "ignore_rules = [\"aws-access-token\"]",
        "ignore_values = [\"QWERTZ\"]",
    ] {
        assert_eq!(
            secrets(&format!("[secrets]\n{config}"), Layers::Secrets, &key),
            []
        );
    }
    let unknown = Config::parse("[secrets]\nignore_rules = [\"nope\"]").unwrap();
    assert!(Scanner::new(unknown, None, Layers::All).is_err());
}

#[test]
fn only_secrets_skips_personal_data() {
    let text = ["someone", "mail.test"].join("@");
    assert_eq!(secrets("", Layers::Secrets, &text), []);
    assert_eq!(secrets("", Layers::All, &text), [(1, "email".to_owned())]);
}

#[test]
fn the_git_directory_is_not_scanned() {
    let files: [(&str, &[u8]); 3] = [
        (".git/index", &[0, 1]),
        ("sub/.git/index", &[0, 1]),
        (".github/a.bin", &[0, 1]),
    ];
    let found = scan_with(denylist(&["unused"]), &files);
    assert_eq!(found, [(".github/a.bin".into(), 0, "file".into())]);
}
