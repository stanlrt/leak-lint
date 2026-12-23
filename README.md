# leak-lint

Scans your files for API keys and personal data before you publish them. You can
also give it a list of names to block, such as your customers or members.

```console
$ leak-lint scan .
docs/setup.md:40: phone
src/config.ts:12: secret (aws-access-token)
test/fixtures/users.json:3: email
```

The output never contains the value it found.

## What it finds

- **Secrets** (`secret`): API keys, tokens and passwords, also in base64, hex or
  URL encoding
- **Email addresses** (`email`)
- **Phone numbers** (`phone`), in international form
- **Network addresses** (`ipv4`, `ipv6`, `mac`): public IP addresses and MAC
  addresses
- **ID numbers** (`numeric-id`): 9 to 13 digits that are not a timestamp
- **Risky files** (`file`): `.env` files, private keys, symlinks, and images or
  other binaries you did not approve
- **Names and other words** (`denylist`) from [your own list](#block-a-list-of-names)
- **Links to sites you block** (`url`), such as chat invites:
  [configuration](#configuration)
- **Your own regexes**: [configuration](#configuration)

## GitHub Action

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

### GitHub code scanning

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

## Command line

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

## Block a list of names

Put the names in a file, one per line:

```text
Ada Example
```

```sh
leak-lint scan . --names names.txt
```

This finds `Ada Example`, `ada-example` and `Example, Ada`. The list can also
hold emails and passwords. Entries under 6 characters or over 4 words are skipped
with a warning.

Do not commit this file.

### In GitHub Actions

Store the list as a secret, but hash it first. Everyone who can edit your
workflows can read your secrets, and hashes do not show them the names.

```mermaid
flowchart LR
    subgraph you["Your server"]
        names["Your database<br/>Ada Example"] --> hash{{"leak-lint hash"}}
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

Run this where the names are, for example in a daily job on your server.
`print-names` stands for your own script or database query:

```sh
print-names | leak-lint hash | gh secret set LEAK_LINT_DENYLIST --repo you/your-repo
```

Then pass the secret to the action:

```yaml
- uses: stanlrt/leak-lint@v1
  with:
    denylist: ${{ secrets.LEAK_LINT_DENYLIST }}
    require-denylist: true   # fail when the secret is missing
```

Do not publish the hashes. They cannot be reversed, but anyone who has them can
check whether a name they guess is on the list.

Pull requests from forks get no secrets, so remove `require-denylist` if you
accept them.

## Configuration

Pass a config file with `--config leak-lint.toml`, or `config: leak-lint.toml` in
the action. Without one, every match is reported.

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

The same file can add checks:

```toml
# Report every link to this site
[[denied_urls]]
host = "chat.example.com"

# Report every match of a regex
[[patterns]]
layer = "customer-id"
any = ['cus_[0-9a-zA-Z]{14}']
```

## License

MIT. The rules for secrets come from
[gitleaks](https://github.com/gitleaks/gitleaks), also MIT
([license](src/secrets/LICENSE-gitleaks)).
