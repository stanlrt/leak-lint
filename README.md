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
ignore_values = ["^test-key-"]       # do not report values that match
ignore_rules = ["generic-api-key"]   # do not run these rules

[binaries]
"logo.png" = "<sha256 of the file>"
```

The rule that found a secret is in brackets in the output:
`secret (aws-access-token)`.

<details>
<summary>All secret rules</summary>

<!-- rules -->
`1password-secret-key`, `1password-service-account-token`, `adafruit-api-key`,
`adobe-client-id`, `adobe-client-secret`, `age-secret-key`, `airtable-api-key`,
`airtable-personnal-access-token`, `algolia-api-key`, `alibaba-access-key-id`,
`alibaba-secret-key`, `anthropic-admin-api-key`, `anthropic-api-key`,
`artifactory-api-key`, `artifactory-reference-token`, `asana-client-id`,
`asana-client-secret`, `atlassian-api-token`,
`authress-service-client-access-key`, `aws-access-token`,
`aws-amazon-bedrock-api-key-long-lived`,
`aws-amazon-bedrock-api-key-short-lived`, `azure-ad-client-secret`,
`beamer-api-token`, `bitbucket-client-id`, `bitbucket-client-secret`,
`bittrex-access-key`, `bittrex-secret-key`, `cisco-meraki-api-key`,
`clickhouse-cloud-api-secret-key`, `clojars-api-token`, `cloudflare-api-key`,
`cloudflare-global-api-key`, `cloudflare-origin-ca-key`, `codecov-access-token`,
`cohere-api-token`, `coinbase-access-token`, `confluent-access-token`,
`confluent-secret-key`, `contentful-delivery-api-token`, `curl-auth-header`,
`curl-auth-user`, `databricks-api-token`, `datadog-access-token`,
`defined-networking-api-token`, `digitalocean-access-token`, `digitalocean-pat`,
`digitalocean-refresh-token`, `discord-api-token`, `discord-client-id`,
`discord-client-secret`, `doppler-api-token`, `droneci-access-token`,
`dropbox-api-token`, `dropbox-long-lived-api-token`,
`dropbox-short-lived-api-token`, `duffel-api-token`, `dynatrace-api-token`,
`easypost-api-token`, `easypost-test-api-token`, `etsy-access-token`,
`facebook-access-token`, `facebook-page-access-token`, `facebook-secret`,
`fastly-api-token`, `finicity-api-token`, `finicity-client-secret`,
`finnhub-access-token`, `flickr-access-token`, `flutterwave-encryption-key`,
`flutterwave-public-key`, `flutterwave-secret-key`, `flyio-access-token`,
`frameio-api-token`, `freemius-secret-key`, `freshbooks-access-token`,
`gcp-api-key`, `generic-api-key`, `github-app-token`, `github-fine-grained-pat`,
`github-oauth`, `github-pat`, `github-refresh-token`, `gitlab-cicd-job-token`,
`gitlab-deploy-token`, `gitlab-feature-flag-client-token`, `gitlab-feed-token`,
`gitlab-incoming-mail-token`, `gitlab-kubernetes-agent-token`,
`gitlab-oauth-app-secret`, `gitlab-pat`, `gitlab-pat-routable`, `gitlab-ptt`,
`gitlab-rrt`, `gitlab-runner-authentication-token`,
`gitlab-runner-authentication-token-routable`, `gitlab-scim-token`,
`gitlab-session-cookie`, `gitter-access-token`, `gocardless-api-token`,
`grafana-api-key`, `grafana-cloud-api-token`, `grafana-service-account-token`,
`harness-api-key`, `hashicorp-tf-api-token`, `hashicorp-tf-password`,
`heroku-api-key`, `heroku-api-key-v2`, `hubspot-api-key`,
`huggingface-access-token`, `huggingface-organization-api-token`,
`infracost-api-token`, `intercom-api-key`, `intra42-client-secret`,
`jfrog-api-key`, `jfrog-identity-token`, `jwt`, `jwt-base64`,
`kraken-access-token`, `kubernetes-secret-yaml`, `kucoin-access-token`,
`kucoin-secret-key`, `launchdarkly-access-token`, `linear-api-key`,
`linear-client-secret`, `linkedin-client-id`, `linkedin-client-secret`,
`lob-api-key`, `lob-pub-api-key`, `looker-client-id`, `looker-client-secret`,
`mailchimp-api-key`, `mailgun-private-api-token`, `mailgun-pub-key`,
`mailgun-signing-key`, `mapbox-api-token`, `mattermost-access-token`,
`maxmind-license-key`, `messagebird-api-token`, `messagebird-client-id`,
`microsoft-teams-webhook`, `netlify-access-token`,
`new-relic-browser-api-token`, `new-relic-insert-key`, `new-relic-user-api-id`,
`new-relic-user-api-key`, `notion-api-token`, `npm-access-token`,
`nuget-config-password`, `nytimes-access-token`, `octopus-deploy-api-key`,
`okta-access-token`, `openai-api-key`, `openshift-user-token`,
`perplexity-api-key`, `pkcs12-file`, `plaid-api-token`, `plaid-client-id`,
`plaid-secret-key`, `planetscale-api-token`, `planetscale-oauth-token`,
`planetscale-password`, `postman-api-token`, `prefect-api-token`, `private-key`,
`privateai-api-token`, `pulumi-api-token`, `pypi-upload-token`,
`rapidapi-access-token`, `readme-api-token`, `rubygems-api-token`,
`scalingo-api-token`, `sendbird-access-id`, `sendbird-access-token`,
`sendgrid-api-token`, `sendinblue-api-token`, `sentry-access-token`,
`sentry-org-token`, `sentry-user-token`, `settlemint-application-access-token`,
`settlemint-personal-access-token`, `settlemint-service-access-token`,
`shippo-api-token`, `shopify-access-token`, `shopify-custom-access-token`,
`shopify-private-app-access-token`, `shopify-shared-secret`, `sidekiq-secret`,
`sidekiq-sensitive-url`, `slack-app-token`, `slack-bot-token`,
`slack-config-access-token`, `slack-config-refresh-token`,
`slack-legacy-bot-token`, `slack-legacy-token`, `slack-legacy-workspace-token`,
`slack-user-token`, `slack-webhook-url`, `snyk-api-token`, `sonar-api-token`,
`sourcegraph-access-token`, `square-access-token`, `squarespace-access-token`,
`stripe-access-token`, `sumologic-access-id`, `sumologic-access-token`,
`telegram-bot-api-token`, `travisci-access-token`, `twilio-api-key`,
`twitch-api-token`, `twitter-access-secret`, `twitter-access-token`,
`twitter-api-key`, `twitter-api-secret`, `twitter-bearer-token`,
`typeform-api-token`, `vault-batch-token`, `vault-service-token`,
`yandex-access-token`, `yandex-api-key`, `yandex-aws-access-token`,
`zendesk-secret-key`
<!-- rules -->

</details>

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
