# leakproof

Finds API keys and personal data in your files before you publish them.

```console
$ leakproof scan .
docs/setup.md:40: phone
src/config.ts:12: secret (aws-access-token)
test/fixtures/users.json:3: email
```

It prints where the problem is, never the value itself.

## Use it in GitHub Actions

```yaml
- uses: actions/checkout@v7
- uses: stanlrt/leakproof@v0
```

The step fails when something is found.

In a private repository, names and email addresses are usually fine. To look for
API keys and passwords only:

```yaml
- uses: stanlrt/leakproof@v0
  with:
    only: secrets
```

## Use it on your machine

Download it from the [releases](https://github.com/stanlrt/leakproof/releases),
or build it:

```sh
cargo install --git https://github.com/stanlrt/leakproof
```

```sh
leakproof scan .                                   # every file except .git
git ls-files -z | leakproof scan . --files-from -  # only files tracked by git
leakproof scan . --only secrets                    # only API keys and passwords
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

## Look for certain people

An email address has a pattern. A name does not, so you have to say which names
to look for. A list of names would be a leak of its own, so leakproof takes a
list of hashes instead.

1. Write the names in a file, one per line, and keep it out of the repository.
2. Turn it into hashes:

   ```sh
   leakproof hash --names < names.txt > denylist.txt
   ```

3. Scan with the hashes:

   ```sh
   leakproof scan . --denylist-file denylist.txt
   ```

"Ada Example" is then also found as `ada-example`, "Example, Ada" and "Example".
Names shorter than 6 letters cannot be found.

For other private words, such as a Wi-Fi password, leave out `--names`.

In GitHub Actions, save the hashes as a secret:

```yaml
- uses: stanlrt/leakproof@v0
  with:
    denylist: ${{ secrets.LEAKPROOF_DENYLIST }}
```

Do not publish the hashes. Anyone who has them can check whether a name they
guess is on the list.

## Allow things

By default nothing is allowed. Put the exceptions in a file and pass it with
`--config leakproof.toml`, or `config: leakproof.toml` in the action.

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
