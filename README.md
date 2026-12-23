# doxcheck

Finds personal data in a source tree before you publish it.

Secret scanners look for API keys. doxcheck looks for people: the names, email
addresses, phone numbers and private links that end up in fixtures, comments
and docs. Run it next to a secret scanner such as gitleaks, not in its place.

## What it finds

| Layer | Finds |
| --- | --- |
| `denylist` | Names, emails and tokens from your own list, which holds hashes only |
| `email` | Email addresses |
| `ipv4`, `ipv6` | Public IP addresses |
| `mac` | MAC addresses, also with `-`, dots or URL encoding |
| `phone` | International phone numbers |
| `url` | Links that give access, such as chat invites and shared documents, on hosts you list |
| `numeric-id` | Standalone numbers of 9 to 13 digits that are not timestamps |
| `file` | `.env` files, private keys, symlinks and binaries you did not approve |
| your own | Any regex you add |

A finding names the file, the line and the layer. It never prints
the value, and hides a path that is itself on the denylist.

## GitHub Action

```yaml
- uses: actions/checkout@v7
- uses: stanlrt/doxcheck@v0
  with:
    config: doxcheck.toml
    denylist: ${{ secrets.DOXCHECK_DENYLIST }}
    require-denylist: true
```

GitHub does not pass secrets to pull requests from forks. Leave
`require-denylist` out on those, and the other layers still run.

## Command line

Download a build from the [releases](https://github.com/stanlrt/doxcheck/releases),
or build it with `cargo install --git https://github.com/stanlrt/doxcheck`.

```sh
doxcheck scan . --config doxcheck.toml
git ls-files -z | doxcheck scan . --files-from -
```

`scan` reads every file under the directory, `.git` included. In a checkout,
pass the tracked files as in the second line.

The exit code is 0 when the tree is clean, 1 when there are findings and 2 when
the scan could not run. An unreadable file or an empty denylist is a 2, never a
clean result.

## Denylist

Put one entry on each line, then hash the file:

```sh
doxcheck hash --names < people.txt > denylist.txt
doxcheck hash < secrets.txt >> denylist.txt
```

`--names` also adds "Last First" and the surname alone. Matching ignores case,
accents and punctuation, and only matches whole words. A name of fewer than 6
characters cannot match, and `hash --names` warns about it.

The hashes are truncated and have no salt. Someone who has the list can test
whether a name they guess is on it, so keep the list in a secret.

## Config

```toml
# No numeric IDs and no `skip_ignored` patterns in these files.
ignore = ["package-lock.json", "**/generated/**"]

[allow]
names = ["Ada Example"]
email_domains = ["example.com"]
emails = ["hello@project.example"]
ipv4 = ["10.0.0.0/8", "192.0.2.0/24"]
ipv6 = ["2001:db8::/32"]
mac_prefixes = ["00:00:5e:00:53"]
urls = ["https://chat.example.com/public-invite"]

[[denied_urls]]
host = "chat.example.com"

[[denied_urls]]
host = "*.meet.example.com"
path = "^/j/"

[[patterns]]
layer = "customer-id"
any = ['cus_[0-9a-zA-Z]{14}']
skip_ignored = true

[binaries]
"logo.png" = "<sha256 of the file>"
```

Nothing is allowed by default, not even private IP ranges.

## License

MIT
