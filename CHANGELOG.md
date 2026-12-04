## v0.20.2
### December 4, 2026

* bump deps for 1.19.x release (#310)
* backport prevent static account self targeting (#302)
* fix generate_resources to use allow for {+name} placeholders (#303)
* Updating x/{crypto,net,sys,text} for 1.19 (#263)
* Backport eventual consistency patches to the 1.19 branch (#261)
* Backport: Forward Performance Standby requests when configuring root credentials (#250)

## v0.23.1
### December 4, 2026

* Update dependencies for the GCP plugin 1.21.x release (#309)
* backport prevent static account self targeting (#301)
* fix generate_resources to allow {+name} placeholders (#304)

## v0.25.2
### December 4, 2026

* bump fix (#307)
* upgrade deps (#305)
* Prevent static account self targeting (#300)

## v0.24.0
## March 18, 2026

IMPROVEMENTS:
* Update dependencies #282:
  * go 1.25.1 => 1.26.1
  * `golang.org/x/time` v0.13.0 => v0.14.0
  * `github.com/hashicorp/vault/sdk` v0.19.0 => v0.23.0
  * `golang.org/x/text` v0.29.0 => v0.33.0
  * `golang.org/x/sys` v0.36.0 => v0.40.0
  * `golang.org/x/crypto` v0.42.0 => v0.47.0
  * `golang.org/x/net` v0.44.0 => v0.49.0
  * `go.opentelemetry.io/auto/sdk` v1.1.0 => v1.2.1
  * `github.com/hashicorp/vault/api` v1.21.0 => v1.22.0
  * `google.golang.org/protobuf` v1.36.9 => v1.36.11
  * `go.opentelemetry.io/otel` v1.37.0 => v1.39.0
  * `go.opentelemetry.io/otel/metric` v1.37.0 => v1.39.0
  * `go.opentelemetry.io/otel/trace` v1.37.0 => v1.39.0
  * `github.com/go-jose/go-jose/v4` v4.1.1 => v4.1.3
* Regenerate iamutil resources

## v0.23.0
### October 7, 2025

* Bump go version to 1.25.1 (#274)
* Automated dependency upgrades (#253)
* update acceptance test for PR #257 (#259)
* [COMPLIANCE] Add Copyright and License Headers (#273)
* init changie (#272)
* Updating backport assistant workflow (#270)
* small change on readme (#266)
* [Compliance] - PR Template Changes Required (#254)
* updating backport gha (#256)
* Update changelog for latest patch releases (#265)
* retry oauth token creation (#260)
* retry verifySecretServiceKeyExists() (#258)
* roleset: Also retry createIamBindings() (#257)

## v0.22.1

IMPROVEMENTS:
* Update Go version to 1.24.5: [GH-264](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/264)

BUG FIXES:
* Address more eventual consistency issues in GCP with rolesets and static-account's [GH-262](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/262)

## v0.22.0

IMPROVEMENTS:
* Update Go version to 1.24.3 and generated resources: [GH-252](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/252)

## v0.21.4

IMPROVEMENTS:
* Update Go version to 1.24.5 and x/net dependencies: [GH-263](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/263)
  * `golang.org/x/crypto` v0.36.0 -> v0.40.0
  * `golang.org/x/net` v0.37.0 -> v0.42.0
  * `golang.org/x/sys` v0.31.0 -> v0.34.0
  * `golang.org/x/text` v0.23.0 -> v0.27.0

BUG FIXES:
* Address more eventual consistency issues in GCP with rolesets and static-account's [GH-261](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/261)

## v0.21.3

BUG FIXES:
* Fix a panic when a performance standby node attempts to write/update config: [GH-249](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/249)

## v0.21.2
IMPROVEMENTS:
* Update dependencies:
  * `golang.org/x/net` v0.35.0 -> v0.36.0: [GH-245](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/245)
  * Update Go version to 1.23.6

BUG FIXES:
* Ensure service accounts are fully propagated in GCP before creating IAM bindings: [GH-246](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/246)

## v0.21.1
IMPROVEMENTS:
* Update dependencies:
  * `golang.org/x/crypto` v0.33.0 -> v0.35.0
  * `github.com/go-jose/go-jose/v4` v4.0.4 -> v4.0.5
  * `github.com/hashicorp/vault/sdk` v0.15.0 -> v0.15.2
  * `golang.org/x/oauth2` v0.26.0 -> v0.27.0

## v0.21.0
IMPROVEMENTS:
* Add support for Vault Enterprise automated root rotation
* Update dependencies [GH-228](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/228)
* Update Go version to 1.23.3

## v0.20.0
IMPROVEMENTS:
* Bump `github.com/docker/docker` from 24.0.9+incompatible to 25.0.6+incompatible: [GH-221](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/221)
* Bump `github.com/hashicorp/go-retryablehttp` from 0.7.1 to 0.7.7: [GH-217](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/217)
* Updated dependencies [[GH-223](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/223)]:
  * `google.golang.org/api` v0.192.0 -> v0.195.0

BUG FIXES:
* Fix resource generation target: [GH-216](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/216)
* Add missing generated resources: [GH-218](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/218)

## v0.19.0

IMPROVEMENTS:
* Bump github.com/hashicorp/go-plugin from v1.5.2 to v1.6.0 to enable running the plugin in containers: [GH-207](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/207)
* Support Workload Identity Federation: [GH-210](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/210)
* Bump `golang.org/x/net` from 0.20.0 to 0.23.0: [GH-209](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/209)
* Bump `github.com/docker/docker` from  v24.0.7+incompatible to  v24.0.9+incompatible: [GH-212](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/212)
* Updated dependencies [[GH-206](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/206)]:
  * `github.com/hashicorp/go-hclog` v1.6.2 -> v1.6.3
  * `github.com/hashicorp/vault/api` v1.11.0 -> v1.13.0
  * `github.com/hashicorp/vault/sdk` v0.10.2 -> v0.12.0
  * `golang.org/x/oauth2` v0.16.0 -> v0.19.0
  * `google.golang.org/api` v0.161.0 -> v0.177.0
  * `github.com/go-jose/go-jose/v3` -> `github.com/go-jose/go-jose/v4`

## v0.18.0

IMPROVEMENTS:
* Updated dependencies [[GH-198](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/198)]:
   * `github.com/hashicorp/go-hclog` v1.5.0 -> v1.6.2
   * `github.com/hashicorp/vault/api` v1.9.2 -> v1.11.0
   * `github.com/hashicorp/vault/sdk` v0.9.2 -> v0.10.2
   * `golang.org/x/oauth2` v0.11.0 -> v0.16.0
   * `google.golang.org/api` v0.138.0 -> v0.161.0
* Bump golang.org/x/crypto from 0.12.0 to 0.17.0: [GH-197](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/197)
* Bump github.com/go-jose/go-jose/v3 from 3.0.0 to 3.0.1: [GH-196](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/196)
* Bump google.golang.org/grpc from 1.57.0 to 1.57.1: [GH-195](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/195)
* Bump golang.org/x/net from 0.14.0 to 0.17.0: [GH-194](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/194)
* Bump github.com/docker/docker from 24.0.5+incompatible to 24.0.7+incompatible: [GH-199](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/199)

## v0.17.0

CHANGES:
* Shuffle around operation IDs to present the best generated client library interface [[GH-190](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/190)]

IMPROVEMENTS:
* Add missing `Query: true` metadata to API definitions [[GH-189](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/189)]
* Updated dependencies [[GH-191](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/191)]:
   * `github.com/hashicorp/hcl` v1.0.0 -> v1.0.1-vault-5
   * `github.com/hashicorp/vault/api` v1.9.1 -> v1.9.2
   * `github.com/hashicorp/vault/sdk` v0.9.0 -> v0.9.2
   * `golang.org/x/oauth2` v0.8.0 -> v0.11.0
   * `google.golang.org/api` v0.124.0 -> v0.138.0

## v0.16.0

IMPROVEMENTS:
* Enable multiplexing [[GH-172](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/172)]
* Updated dependencies:
   * `github.com/hashicorp/go-hclog` v1.4.0 -> v1.5.0
   * `github.com/hashicorp/vault/api` v1.8.3 -> v1.9.1
   * `github.com/hashicorp/vault/sdk` v0.7.0 -> v0.9.0
   * `golang.org/x/oauth2` v0.4.0 -> v0.8.0
   * `google.golang.org/api` v0.109.0 -> v0.124.0

## v0.15.0

IMPROVEMENTS:

* Added support for impersonated accounts [[GH-129](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/129)}

BUG FIXES:

* Fix issue where IAM bindings were not preserved during policy update [[GH-114](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/114)]
* Fix issue where duplicate service account keys would be created for rotate root
  on standby or  [[GH-153](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/153)]
* Changes user-agent header value to use correct Vault version information and include
  the plugin type and name in the comment section. [[GH-164](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/164)]

## v0.14.0

IMPROVEMENTS:

* Updates dependencies: `google.golang.org/api@v0.83.0`, `github.com/hashicorp/go-gcp-common@v0.8.0` [[GH-142](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/142)]

## v0.13.1

BUG FIXES:

* Fixes duplicate static account key creation from performance secondary clusters [[GH-144](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/144)]

## v0.12.1

BUG FIXES:

* Fixes duplicate static account key creation from performance secondary clusters [[GH-144](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/144)]

## v0.11.1

BUG FIXES:

* Fixes role bindings for BigQuery dataset resources [[GH-130](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/130)]

## v0.10.3

BUG FIXES:

* Fixes role bindings for BigQuery dataset resources [[GH-130](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/130)]

## v0.9.1

BUG FIXES:

* Fixes role bindings for BigQuery dataset resources [[GH-130](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/130)]

## 0.8.1

IMPROVEMENTS:

* Truncate ServiceAccount display names longer than 100 characters [[GH-87](https://github.com/hashicorp/vault-plugin-secrets-gcp/pull/87)]
