# leak-lint

Finds API keys and personal data in your files before you publish them. It also
finds the people *you* name, without showing their names to anyone.

```console
$ leak-lint scan .
docs/setup.md:40: phone
src/config.ts:12: secret (aws-access-token)
test/fixtures/users.json:3: email
```

It prints where the problem is, never the value itself.

```mermaid
flowchart LR
    files["Your files"] --> scan["leak-lint scan"]
    rules["Built-in rules"] --> scan
    names["Your list of names<br/>(optional)"] --> scan
    scan -->|nothing found| ok["Build passes"]
    scan -->|something found| fail["Build fails"]
```

- **Built-in rules** find API keys, passwords, email addresses, phone numbers and
  IP addresses.
- **Your list** finds people: members, customers, colleagues.

## Use it in GitHub Actions

```yaml
- uses: actions/checkout@v7
- uses: stanlrt/leak-lint@v1
```

The step fails when something is found.

In a private repository, names and email addresses are usually fine. To look for
API keys and passwords only:

```yaml
- uses: stanlrt/leak-lint@v1
  with:
    only: secrets
```

### Show the findings in the Security tab

GitHub code scanning can list each finding and point to its line. It is free for
public repositories.

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - uses: stanlrt/leak-lint@v1
    with:
      sarif: leak-lint.sarif
  - uses: github/codeql-action/upload-sarif@v4
    if: ${{ !cancelled() }}
    with:
      sarif_file: leak-lint.sarif
```

## Use it on your machine

Download it from the [releases](https://github.com/stanlrt/leak-lint/releases),
or build it:

```sh
cargo install --git https://github.com/stanlrt/leak-lint
```

```sh
leak-lint scan .                                   # every file except .git
git ls-files -z | leak-lint scan . --files-from -  # only files tracked by git
leak-lint scan . --only secrets                    # only API keys and passwords
```

Exit code: `0` nothing found, `1` something found, `2` the scan could not run.

## What it finds

| Name | What |
| --- | --- |
| `secret` | API keys, tokens and passwords, also in base64, hex or URL encoding |
| `email` | Email addresses |
| `phone` | International phone numbers |
| `ipv4`, `ipv6`, `mac` | Public IP addresses and MAC addresses |
| `numeric-id` | Numbers of 9 to 13 digits that are not timestamps |
| `file` | `.env` files, private keys, symlinks, and images or other binaries you did not approve |
| `url` | Private links, such as chat invites, on sites you choose |
| `denylist` | People and words you choose |

The last two do nothing until you set them up.

## Find certain people

An email address has a pattern, so it is found without your help. A name does
not. Give leak-lint a file with the names, one per line:

```sh
leak-lint scan . --names names.txt
```

"Ada Example" is then also found as `ada-example` and "Example, Ada". Other
private words work too, such as a Wi-Fi password. An entry needs at least 6
characters.

Keep the file out of the repository. Best is a script that writes it from your
database just before the scan, so it is never out of date.

### In GitHub Actions: hide the names

A GitHub secret keeps the names from the public, but not from everyone who can
change your workflows. So turn the names into hashes first. The scan hashes the
words in your files too, and compares hashes with hashes:

```mermaid
flowchart LR
    subgraph you["Your computer"]
        names["names.txt<br/>Ada Example"] --> hash{{"leak-lint hash"}}
    end
    subgraph github["GitHub"]
        secret["Secret, no names in it<br/>afd90c3ac65ba828"]
        file["docs/thanks.md, line 7<br/>Thanks to ada-example!"]
        scan{{"leak-lint scan<br/>hashes the words in your files<br/>and compares"}}
        result["Build fails<br/>docs/thanks.md:7: denylist"]
        secret --> scan
        file --> scan
        scan -->|same hash| result
    end
    hash -->|only hashes| secret
```

1. On your computer, make the hashes: `leak-lint hash < names.txt`
2. Save the output as a repository secret, here `LEAK_LINT_DENYLIST`.
3. Use it:

   ```yaml
   - uses: stanlrt/leak-lint@v1
     with:
       denylist: ${{ secrets.LEAK_LINT_DENYLIST }}
       require-denylist: true   # fail when the secret is missing
   ```

A hash cannot be turned back into a name. It can confirm a guess, though: someone
who has the hashes can test whether "Ada Example" is among them. So keep them in
a secret, not in the repository.

GitHub gives no secrets to pull requests from forks. Leave out
`require-denylist` there, and everything but the names is still checked.

## Allow things

By default nothing is allowed. Put the exceptions in a file and pass it with
`--config leak-lint.toml`, or `config: leak-lint.toml` in the action.

```toml
[allow]
names = ["Ada Example"]
email_domains = ["example.com"]
emails = ["hello@project.example"]
ipv4 = ["10.0.0.0/8"]
ipv6 = ["2001:db8::/32"]
mac_prefixes = ["00:00:5e:00:53"]
urls = ["https://chat.example.com/public-invite"]

[secrets]
allow = ["^test-key-"]           # values that only look like a secret
disabled = ["generic-api-key"]   # rules to turn off

[binaries]
"logo.png" = "<sha256 of the file>"
```

The same file adds things to look for:

```toml
# Any link on this site
[[denied_urls]]
host = "chat.example.com"

# Your own pattern
[[patterns]]
layer = "customer-id"
any = ['cus_[0-9a-zA-Z]{14}']
```

## License

MIT. The rules for secrets come from
[gitleaks](https://github.com/gitleaks/gitleaks), also MIT
([license](src/secrets/LICENSE-gitleaks)).
