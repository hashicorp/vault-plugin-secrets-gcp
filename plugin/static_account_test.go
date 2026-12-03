// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0

package gcpsecrets

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-gcp-common/gcputil"
	"github.com/hashicorp/vault/sdk/helper/pluginidentityutil"
	"github.com/hashicorp/vault/sdk/helper/pluginutil"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/iam/v1"
)

const (
	staticIdentityProject     = "test-project"
	staticIdentityRootEmail   = "mount@test-project.iam.gserviceaccount.com"
	staticIdentityRootID      = "123456789012345678901"
	staticIdentityOtherEmail  = "other@test-project.iam.gserviceaccount.com"
	staticIdentityOtherID     = "987654321098765432109"
	staticIdentitySourceEmail = "source@test-project.iam.gserviceaccount.com"

	staticIdentityWIFAudience      = "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/vault"
	staticIdentityImpersonationURL = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + staticIdentityRootEmail + ":generateAccessToken"
	staticIdentityTokenURL         = "https://oauth2.googleapis.com/token"
	staticIdentityIssuedToken      = "issued-access-token"

	staticIdentitySelfTargetError   = "static account cannot target the GCP secrets engine's own service account"
	staticIdentityUndeterminedError = "unable to determine GCP secrets engine identity"
)

// staticIdentityConfigs returns mount configurations whose service account
// (staticIdentityRootEmail) can be determined from config alone.
func staticIdentityConfigs(t *testing.T) []struct {
	name string
	cfg  config
} {
	t.Helper()
	return []struct {
		name string
		cfg  config
	}{
		{"service_account credentials", config{CredentialsRaw: staticIdentityServiceAccountJSON(t, staticIdentityRootEmail)}},
		{"impersonated_service_account credentials", config{CredentialsRaw: staticIdentityImpersonatedCredentials(t, staticIdentityRootEmail)}},
		{"external_account credentials with impersonation", config{CredentialsRaw: staticIdentityJSON(t, map[string]interface{}{
			"type":                              "external_account",
			"audience":                          "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/provider",
			"subject_token_type":                "urn:ietf:params:oauth:token-type:jwt",
			"token_url":                         "https://sts.googleapis.com/v1/token",
			"service_account_impersonation_url": staticIdentityImpersonationURL,
			"credential_source":                 map[string]interface{}{"file": "/dev/null"},
		})}},
		{"plugin workload identity federation", config{
			PluginIdentityTokenParams: pluginidentityutil.PluginIdentityTokenParams{IdentityTokenAudience: staticIdentityWIFAudience},
			ServiceAccountEmail:       staticIdentityRootEmail,
		}},
	}
}

type staticIdentityTestSetup func(*testing.T) (*backend, logical.Storage, *staticAccountIdentityTransport, context.Context)

// staticAccountIdentityExistingPaths are the requests that use an already
// stored static account to produce credentials or change the account.
var staticAccountIdentityExistingPaths = []struct {
	name       string
	suffix     string
	operation  logical.Operation
	secretType string
}{
	{"read-key", "/key", logical.ReadOperation, SecretTypeKey},
	{"write-key", "/key", logical.UpdateOperation, SecretTypeKey},
	{"read-token", "/token", logical.ReadOperation, SecretTypeAccessToken},
	{"write-token", "/token", logical.UpdateOperation, SecretTypeAccessToken},
	{"update-key-account", "", logical.UpdateOperation, SecretTypeKey},
	{"update-token-account", "", logical.UpdateOperation, SecretTypeAccessToken},
	{"rotate-key", "/rotate-key", logical.UpdateOperation, SecretTypeAccessToken},
}

// testExistingStaticAccountIdentity models static accounts saved before the
// protection existed, so every path that uses them must check the target.
func testExistingStaticAccountIdentity(t *testing.T, setup staticIdentityTestSetup) {
	t.Helper()
	for _, target := range []gcputil.ServiceAccountId{
		{Project: "-", EmailOrId: staticIdentityRootEmail},
		{Project: staticIdentityProject, EmailOrId: staticIdentityRootID},
		{Project: "-", EmailOrId: strings.ToUpper(staticIdentityRootEmail)},
	} {
		for _, tc := range staticAccountIdentityExistingPaths {
			t.Run(fmt.Sprintf("%s/%s", target.ResourceName(), tc.name), func(t *testing.T) {
				b, storage, transport, ctx := setup(t)
				saveStaticIdentityAccount(t, ctx, storage, "self-test", tc.secretType, target)
				before, err := storage.Get(ctx, "static-account/self-test")
				require.NoError(t, err)

				req := &logical.Request{
					Operation: tc.operation,
					Path:      "static-account/self-test" + tc.suffix,
					Storage:   storage,
				}
				if tc.suffix == "" {
					req.Data = map[string]interface{}{
						"service_account_email": target.EmailOrId,
						"secret_type":           tc.secretType,
					}
				}
				resp, err := b.HandleRequest(ctx, req)

				assertStaticAccountIdentityRejected(t, resp, err, transport)
				after, err := storage.Get(ctx, "static-account/self-test")
				require.NoError(t, err)
				require.NotNil(t, after)
				assert.True(t, bytes.Equal(before.Value, after.Value), "rejected requests must not change the stored account")
			})
		}
	}
}

// AC1: creating a static account for the mount's own service account is
// rejected before anything is created in GCP or stored in Vault.
func TestStaticAccountIdentity_Create(t *testing.T) {
	for _, mount := range staticIdentityConfigs(t) {
		for _, target := range []string{staticIdentityRootEmail, staticIdentityRootID, strings.ToUpper(staticIdentityRootEmail)} {
			for _, secretType := range []string{SecretTypeKey, SecretTypeAccessToken} {
				t.Run(fmt.Sprintf("%s/%s/%s", mount.name, target, secretType), func(t *testing.T) {
					b, storage, transport, ctx := setupStaticAccountIdentityTest(t, mount.cfg)

					resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "self-test", target, secretType)

					assertStaticAccountIdentityRejected(t, resp, err, transport)
					assertStaticIdentityAccountNotStored(t, ctx, storage, "self-test")
				})
			}
		}
	}
}

// AC2: existing static accounts that target the mount's own service account
// cannot be used to get keys or tokens, rotated, or updated.
func TestStaticAccountIdentity_ExistingAccount(t *testing.T) {
	for _, mount := range staticIdentityConfigs(t) {
		t.Run(mount.name, func(t *testing.T) {
			testExistingStaticAccountIdentity(t, func(t *testing.T) (*backend, logical.Storage, *staticAccountIdentityTransport, context.Context) {
				return setupStaticAccountIdentityTest(t, mount.cfg)
			})
		})
	}
}

// Deleting a static account that targets the mount's own service account must
// still work so operators can clean these accounts up.
func TestStaticAccountIdentity_DeleteAllowed(t *testing.T) {
	for _, secretType := range []string{SecretTypeKey, SecretTypeAccessToken} {
		t.Run(secretType, func(t *testing.T) {
			b, storage, _, ctx := setupStaticAccountIdentityTest(t, staticIdentityConfigs(t)[0].cfg)
			saveStaticIdentityAccount(t, ctx, storage, "self-test", secretType,
				gcputil.ServiceAccountId{Project: "-", EmailOrId: staticIdentityRootEmail})

			handleStaticIdentityRequest(t, ctx, b, storage, logical.DeleteOperation, "static-account/self-test", nil)
			assertStaticIdentityAccountNotStored(t, ctx, storage, "self-test")
		})
	}
}

// AC3: a mount identity configured with a different email case still matches.
func TestStaticAccountIdentity_MixedCaseMountIdentity(t *testing.T) {
	upperEmail := strings.ToUpper(staticIdentityRootEmail)
	for _, mount := range []struct {
		name string
		cfg  config
	}{
		{"service_account credentials", config{CredentialsRaw: staticIdentityServiceAccountJSON(t, upperEmail)}},
		{"plugin workload identity federation", config{
			PluginIdentityTokenParams: pluginidentityutil.PluginIdentityTokenParams{IdentityTokenAudience: staticIdentityWIFAudience},
			ServiceAccountEmail:       upperEmail,
		}},
	} {
		for _, target := range []string{staticIdentityRootEmail, staticIdentityRootID} {
			t.Run(mount.name+"/"+target, func(t *testing.T) {
				b, storage, transport, ctx := setupStaticAccountIdentityTest(t, mount.cfg)

				resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "self-test", target, SecretTypeKey)

				assertStaticAccountIdentityRejected(t, resp, err, transport)
				assertStaticIdentityAccountNotStored(t, ctx, storage, "self-test")
			})
		}
	}
}

// AC3: a full resource name is not accepted as service_account_email, so it
// cannot be used to reach the mount identity.
func TestStaticAccountIdentity_ResourceNameRejected(t *testing.T) {
	for _, mount := range staticIdentityConfigs(t) {
		for _, target := range []string{
			"projects/" + staticIdentityProject + "/serviceAccounts/" + staticIdentityRootEmail,
			"projects/-/serviceAccounts/" + staticIdentityRootID,
		} {
			t.Run(mount.name+"/"+target, func(t *testing.T) {
				b, storage, transport, ctx := setupStaticAccountIdentityTest(t, mount.cfg)
				// Create retries failed service account lookups until the request
				// deadline, so keep the deadline short.
				reqCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()

				resp, err := createStaticIdentityAccountRequest(reqCtx, b, storage, "self-test", target, SecretTypeKey)
				if err == nil && resp != nil {
					err = resp.Error()
				}
				require.Error(t, err)
				assertStaticIdentityNoCredentialsIssued(t, resp, transport)
				assertStaticIdentityAccountNotStored(t, ctx, storage, "self-test")
			})
		}
	}
}

// AC3: impersonating the mount identity by numeric ID resolves it through IAM.
func TestStaticAccountIdentity_ImpersonatedServiceAccountByID(t *testing.T) {
	b, storage, transport, ctx := setupStaticAccountIdentityTest(t, config{
		CredentialsRaw: staticIdentityImpersonatedCredentials(t, staticIdentityRootID),
	})

	resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "self-test", staticIdentityRootEmail, SecretTypeKey)

	assertStaticAccountIdentityRejected(t, resp, err, transport)
	assertStaticIdentityAccountNotStored(t, ctx, storage, "self-test")
}

// AC4: static accounts for other service accounts keep working.
func TestStaticAccountIdentity_OtherAccount(t *testing.T) {
	for _, mount := range staticIdentityConfigs(t) {
		t.Run(mount.name+"/"+SecretTypeKey, func(t *testing.T) {
			b, storage, transport, ctx := setupStaticAccountIdentityTest(t, mount.cfg)
			testStaticIdentityOtherKeyAccount(t, ctx, b, storage, transport)
		})

		t.Run(mount.name+"/"+SecretTypeAccessToken, func(t *testing.T) {
			b, storage, transport, ctx := setupStaticAccountIdentityTest(t, mount.cfg)
			testStaticIdentityOtherTokenAccount(t, ctx, b, storage, transport)
		})
	}
}

func testStaticIdentityOtherKeyAccount(t *testing.T, ctx context.Context, b *backend, storage logical.Storage, transport *staticAccountIdentityTransport) {
	t.Helper()
	createStaticIdentityAccount(t, ctx, b, storage, "other", SecretTypeKey)
	for _, op := range []logical.Operation{logical.ReadOperation, logical.UpdateOperation} {
		resp := handleStaticIdentityRequest(t, ctx, b, storage, op, "static-account/other/key", nil)
		assert.NotEmpty(t, resp.Data["private_key_data"])
		require.NotNil(t, resp.Secret)
		assert.Equal(t, "other", resp.Secret.InternalData["static_account"])
	}
	handleStaticIdentityRequest(t, ctx, b, storage, logical.UpdateOperation, "static-account/other", map[string]interface{}{
		"service_account_email": staticIdentityOtherEmail,
		"secret_type":           SecretTypeKey,
	})
	assert.Equal(t, []string{staticIdentityOtherID, staticIdentityOtherID}, transport.keyCreateIDs())
}

func testStaticIdentityOtherTokenAccount(t *testing.T, ctx context.Context, b *backend, storage logical.Storage, transport *staticAccountIdentityTransport) {
	t.Helper()
	createStaticIdentityAccount(t, ctx, b, storage, "other", SecretTypeAccessToken)
	for _, op := range []logical.Operation{logical.ReadOperation, logical.UpdateOperation} {
		resp := handleStaticIdentityRequest(t, ctx, b, storage, op, "static-account/other/token", nil)
		assert.Equal(t, staticIdentityIssuedToken, resp.Data["token"])
	}
	handleStaticIdentityRequest(t, ctx, b, storage, logical.UpdateOperation, "static-account/other/rotate-key", nil)
	handleStaticIdentityRequest(t, ctx, b, storage, logical.UpdateOperation, "static-account/other", map[string]interface{}{
		"service_account_email": staticIdentityOtherEmail,
		"secret_type":           SecretTypeAccessToken,
	})
	assert.Equal(t, []string{staticIdentityOtherID, staticIdentityOtherID}, transport.keyCreateIDs())
	assert.Equal(t, 2, transport.tokenCount())
}

// Credentials that are not a service account have no service account to
// protect, so static accounts must still be allowed.
func TestStaticAccountIdentity_KnownNonServiceAccountCredentials(t *testing.T) {
	for _, tc := range []struct {
		name        string
		credentials string
	}{
		{
			name: "authorized user",
			credentials: staticIdentityJSON(t, map[string]string{
				"type": "authorized_user", "client_id": "fake-client-id",
				"client_secret": "fake-client-secret", "refresh_token": "fake-refresh-token",
			}),
		},
		{
			name: "external account without impersonation",
			credentials: staticIdentityJSON(t, map[string]interface{}{
				"type":               "external_account",
				"audience":           "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/provider",
				"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
				"token_url":          "https://sts.googleapis.com/v1/token",
				"credential_source":  map[string]interface{}{"file": "/dev/null"},
			}),
		},
		{
			name: "external account authorized user",
			credentials: staticIdentityJSON(t, map[string]string{
				"type":          "external_account_authorized_user",
				"audience":      "//iam.googleapis.com/locations/global/workforcePools/pool/providers/provider",
				"refresh_token": "fake-refresh-token",
			}),
		},
		{
			name: "OAuth client credentials",
			credentials: staticIdentityJSON(t, map[string]interface{}{
				"installed": map[string]interface{}{
					"client_id": "fake-client-id", "redirect_uris": []string{"http://localhost"},
					"auth_uri": "https://accounts.google.com/o/oauth2/auth",
				},
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, transport, ctx := setupStaticAccountIdentityTest(t, config{})
			injectStaticIdentityCredentials(t, b, transport, tc.credentials)

			resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "target", staticIdentityRootEmail, SecretTypeKey)

			require.NoError(t, err)
			require.False(t, resp.IsError(), "credentials that are not a service account must be allowed: %v", resp.Error())
			assertStaticIdentityAccountStored(t, ctx, storage, "target")
		})
	}
}

// Impersonation URLs outside the default googleapis.com universe, or using a
// Private Service Connect endpoint, must still be parsed and checked.
func TestStaticAccountIdentity_ImpersonationURLHosts(t *testing.T) {
	for _, host := range []string{
		"iamcredentials.apis-tpclp.goog",
		"iamcredentials-myendpoint.p.googleapis.com",
	} {
		t.Run(host, func(t *testing.T) {
			b, storage, transport, ctx := setupStaticAccountIdentityTest(t, config{
				CredentialsRaw: staticIdentityJSON(t, map[string]interface{}{
					"type":                              "external_account",
					"audience":                          "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/provider",
					"subject_token_type":                "urn:ietf:params:oauth:token-type:jwt",
					"token_url":                         "https://sts.googleapis.com/v1/token",
					"service_account_impersonation_url": strings.Replace(staticIdentityImpersonationURL, "iamcredentials.googleapis.com", host, 1),
					"credential_source":                 map[string]interface{}{"file": "/dev/null"},
				}),
			})

			resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "self-test", staticIdentityRootEmail, SecretTypeKey)

			assertStaticAccountIdentityRejected(t, resp, err, transport)
			assertStaticIdentityAccountNotStored(t, ctx, storage, "self-test")
		})
	}
}

// AC5: if the mount identity cannot be determined, requests fail closed.
func TestStaticAccountIdentity_UnresolvedCredentials(t *testing.T) {
	for _, tc := range []struct {
		name        string
		credentials string
	}{
		{
			name:        "unsupported type",
			credentials: staticIdentityJSON(t, map[string]string{"type": "gdch_service_account"}),
		},
		{
			name:        "service account without client email",
			credentials: staticIdentityJSON(t, map[string]string{"type": "service_account"}),
		},
		{
			name:        "impersonation identifier is not an email or numeric ID",
			credentials: staticIdentityImpersonatedCredentials(t, "not-an-email-or-id"),
		},
		{
			name: "malformed impersonation URL",
			credentials: staticIdentityJSON(t, map[string]interface{}{
				"type":                              "impersonated_service_account",
				"service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + staticIdentityRootEmail,
			}),
		},
		{
			name: "impersonation URL for another host",
			credentials: staticIdentityJSON(t, map[string]interface{}{
				"type":                              "impersonated_service_account",
				"service_account_impersonation_url": strings.Replace(staticIdentityImpersonationURL, "iamcredentials.googleapis.com", "example.com", 1),
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, transport, ctx := setupStaticAccountIdentityTest(t, config{})
			injectStaticIdentityCredentials(t, b, transport, tc.credentials)

			resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "target", staticIdentityOtherEmail, SecretTypeKey)

			assertStaticAccountIdentityUndetermined(t, resp, err, transport)
			assertStaticIdentityAccountNotStored(t, ctx, storage, "target")
		})
	}
}

// AC5: if IAM does not return an email for a numeric impersonation ID, the
// request fails closed instead of skipping the check.
func TestStaticAccountIdentity_UnresolvedIAMEmail(t *testing.T) {
	b, storage, transport, ctx := setupStaticAccountIdentityTest(t, config{
		CredentialsRaw: staticIdentityImpersonatedCredentials(t, staticIdentityRootID),
	})
	saveStaticIdentityAccount(t, ctx, storage, "target", SecretTypeKey,
		gcputil.ServiceAccountId{Project: staticIdentityProject, EmailOrId: staticIdentityOtherEmail})
	transport.setOmitEmail(staticIdentityRootID)

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.ReadOperation,
		Path:      "static-account/target/key",
		Storage:   storage,
	})

	assertStaticAccountIdentityUndetermined(t, resp, err, transport)
}

// Plugin WIF reads the mount identity from config, so changing
// service_account_email must clear credentials built for the old account.
func TestStaticAccountIdentity_WIFEmailChange(t *testing.T) {
	conf := logical.TestBackendConfig()
	conf.StorageView = new(logical.InmemStorage)
	conf.System = supportedPluginIdentitySystemView{}
	b := Backend()
	require.NoError(t, b.Setup(context.Background(), conf))
	storage := conf.StorageView
	saveStaticIdentityConfig(t, storage, config{
		PluginIdentityTokenParams: pluginidentityutil.PluginIdentityTokenParams{IdentityTokenAudience: staticIdentityWIFAudience},
		ServiceAccountEmail:       staticIdentityRootEmail,
	})
	transport := newStaticAccountIdentityTransport(t)
	injectStaticIdentityCredentials(t, b, transport, "")

	handleStaticIdentityRequest(t, context.Background(), b, storage, logical.UpdateOperation, "config", map[string]interface{}{
		"service_account_email": staticIdentityOtherEmail,
	})

	rebuilt := false
	_, err := b.cache.Fetch("credentials", cacheTime, func() (interface{}, error) {
		rebuilt = true
		return &google.Credentials{}, nil
	})
	require.NoError(t, err)
	require.True(t, rebuilt, "changing the WIF service account must clear credentials built for the old account")

	injectStaticIdentityCredentials(t, b, transport, "")
	ctx := staticIdentityRequestContext(t, transport)

	resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "new-identity", staticIdentityOtherEmail, SecretTypeKey)
	assertStaticAccountIdentityRejected(t, resp, err, transport)
	assertStaticIdentityAccountNotStored(t, ctx, storage, "new-identity")

	createStaticIdentityAccount(t, ctx, b, storage, "old-identity", SecretTypeKey, staticIdentityRootEmail)
}

func TestStaticAccountIdentity_MetadataCredentials(t *testing.T) {
	for _, target := range []string{staticIdentityRootEmail, staticIdentityRootID} {
		for _, secretType := range []string{SecretTypeKey, SecretTypeAccessToken} {
			t.Run(fmt.Sprintf("create/%s/%s", target, secretType), func(t *testing.T) {
				b, storage, transport, ctx, _ := setupStaticAccountMetadataTest(t, staticIdentityRootEmail)

				resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "self-test", target, secretType)

				assertStaticAccountIdentityRejected(t, resp, err, transport)
				assertStaticIdentityAccountNotStored(t, ctx, storage, "self-test")
			})
		}
	}

	t.Run("create/no-config", func(t *testing.T) {
		b, storage, transport, ctx, _ := setupStaticAccountMetadataTest(t, staticIdentityRootEmail)
		require.NoError(t, storage.Delete(ctx, "config"))

		resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "self-test", staticIdentityRootEmail, SecretTypeKey)

		assertStaticAccountIdentityRejected(t, resp, err, transport)
		assertStaticIdentityAccountNotStored(t, ctx, storage, "self-test")
	})

	t.Run("existing", func(t *testing.T) {
		testExistingStaticAccountIdentity(t, func(t *testing.T) (*backend, logical.Storage, *staticAccountIdentityTransport, context.Context) {
			b, storage, transport, ctx, _ := setupStaticAccountMetadataTest(t, staticIdentityRootEmail)
			return b, storage, transport, ctx
		})
	})

	t.Run("other-account/"+SecretTypeKey, func(t *testing.T) {
		b, storage, transport, ctx, _ := setupStaticAccountMetadataTest(t, staticIdentityRootEmail)
		testStaticIdentityOtherKeyAccount(t, ctx, b, storage, transport)
	})

	t.Run("other-account/"+SecretTypeAccessToken, func(t *testing.T) {
		b, storage, transport, ctx, _ := setupStaticAccountMetadataTest(t, staticIdentityRootEmail)
		testStaticIdentityOtherTokenAccount(t, ctx, b, storage, transport)
	})

	// The metadata identity is read on each request, so a change is picked up
	// without waiting for cached credentials to expire.
	t.Run("identity-change", func(t *testing.T) {
		b, storage, transport, ctx, md := setupStaticAccountMetadataTest(t, staticIdentityOtherEmail)
		createStaticIdentityAccount(t, ctx, b, storage, "target", SecretTypeKey, staticIdentityRootEmail)

		md.setEmail(staticIdentityRootEmail)
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "static-account/target/key",
			Storage:   storage,
		})

		assertStaticAccountIdentityRejected(t, resp, err, transport)
	})

	t.Run("federated-identity-allowed", func(t *testing.T) {
		b, storage, _, ctx, _ := setupStaticAccountMetadataTest(t, "test-project.svc.id.goog[namespace/service-account]")
		createStaticIdentityAccount(t, ctx, b, storage, "target", SecretTypeKey, staticIdentityRootEmail)
	})

	t.Run("lookup-failure-fails-closed", func(t *testing.T) {
		b, storage, transport, ctx, md := setupStaticAccountMetadataTest(t, staticIdentityRootEmail)
		md.setUnavailable()

		resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "target", staticIdentityOtherEmail, SecretTypeKey)

		assertStaticAccountIdentityUndetermined(t, resp, err, transport)
		assertStaticIdentityAccountNotStored(t, ctx, storage, "target")
	})
}

// When application default credentials come from a credentials file, the
// file's identity is protected rather than the metadata server's.
func TestStaticAccountIdentity_ADCCredentialsFile(t *testing.T) {
	for _, tc := range []struct {
		name          string
		fileEmail     string
		metadataEmail string
		reject        bool
	}{
		{"file identity matches target", staticIdentityRootEmail, staticIdentityOtherEmail, true},
		{"metadata identity matches target but file does not", staticIdentityOtherEmail, staticIdentityRootEmail, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, transport, ctx, _ := setupStaticAccountMetadataTest(t, tc.metadataEmail)
			credentialsPath := filepath.Join(t.TempDir(), "credentials.json")
			require.NoError(t, os.WriteFile(credentialsPath, []byte(staticIdentityServiceAccountJSON(t, tc.fileEmail)), 0o600))
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentialsPath)
			// Rebuild only the credentials from the file; keep the mocked HTTP client.
			b.cache.Expire("credentials")

			resp, err := createStaticIdentityAccountRequest(ctx, b, storage, "target", staticIdentityRootEmail, SecretTypeKey)

			if tc.reject {
				assertStaticAccountIdentityRejected(t, resp, err, transport)
				assertStaticIdentityAccountNotStored(t, ctx, storage, "target")
				return
			}
			require.NoError(t, err)
			require.False(t, resp.IsError(), "targeting the metadata identity must be allowed when ADC uses another account: %v", resp.Error())
			assertStaticIdentityAccountStored(t, ctx, storage, "target")
		})
	}
}

func createStaticIdentityAccountRequest(ctx context.Context, b *backend, storage logical.Storage, name, email, secretType string) (*logical.Response, error) {
	return b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "static-account/" + name,
		Storage:   storage,
		Data: map[string]interface{}{
			"service_account_email": email,
			"secret_type":           secretType,
			"token_scopes":          []string{iam.CloudPlatformScope},
		},
	})
}

// createStaticIdentityAccount creates a static account that must succeed. It
// targets staticIdentityOtherEmail unless an email is given.
func createStaticIdentityAccount(t *testing.T, ctx context.Context, b *backend, storage logical.Storage, name, secretType string, email ...string) {
	t.Helper()
	target := staticIdentityOtherEmail
	if len(email) > 0 {
		target = email[0]
	}
	resp, err := createStaticIdentityAccountRequest(ctx, b, storage, name, target, secretType)
	require.NoError(t, err)
	require.False(t, resp.IsError(), "creating a static account for %s must succeed: %v", target, resp.Error())
}

// saveStaticIdentityAccount writes a static account directly to storage, as
// if it had been created before the protection existed.
func saveStaticIdentityAccount(t *testing.T, ctx context.Context, storage logical.Storage, name, secretType string, target gcputil.ServiceAccountId) {
	t.Helper()
	account := &StaticAccount{
		Name:             name,
		SecretType:       secretType,
		ServiceAccountId: target,
	}
	if secretType == SecretTypeAccessToken {
		account.TokenGen = &TokenGenerator{
			KeyName:    target.ResourceName() + "/keys/old",
			B64KeyJSON: staticIdentityKeyData(t, staticIdentityRootEmail),
			Scopes:     []string{iam.CloudPlatformScope},
		}
	}
	require.NoError(t, account.save(ctx, storage))
}

func handleStaticIdentityRequest(t *testing.T, ctx context.Context, b *backend, storage logical.Storage, op logical.Operation, path string, data map[string]interface{}) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(ctx, &logical.Request{Operation: op, Path: path, Storage: storage, Data: data})
	require.NoError(t, err)
	if resp == nil {
		return &logical.Response{}
	}
	require.False(t, resp.IsError(), "%s %s must succeed: %v", op, path, resp.Error())
	return resp
}

func assertStaticAccountIdentityRejected(t *testing.T, resp *logical.Response, err error, transport *staticAccountIdentityTransport) {
	t.Helper()
	if err == nil && resp != nil {
		err = resp.Error()
	}
	require.Error(t, err, "must reject the mount's own service account")
	assert.Contains(t, err.Error(), staticIdentitySelfTargetError)
	assertStaticIdentityNoCredentialsIssued(t, resp, transport)
}

func assertStaticAccountIdentityUndetermined(t *testing.T, resp *logical.Response, err error, transport *staticAccountIdentityTransport) {
	t.Helper()
	if err == nil && resp != nil {
		err = resp.Error()
	}
	require.Error(t, err, "must reject when the mount identity cannot be determined")
	assert.Contains(t, err.Error(), staticIdentityUndeterminedError)
	assertStaticIdentityNoCredentialsIssued(t, resp, transport)
}

func assertStaticIdentityNoCredentialsIssued(t *testing.T, resp *logical.Response, transport *staticAccountIdentityTransport) {
	t.Helper()
	if resp != nil {
		assert.NotContains(t, resp.Data, "private_key_data", "must not return a key")
		assert.NotContains(t, resp.Data, "token", "must not return a token")
		assert.Nil(t, resp.Secret, "must not issue a secret")
	}
	assert.Empty(t, transport.keyCreateIDs(), "must not create service account keys")
	assert.Zero(t, transport.tokenCount(), "must not issue access tokens")
}

func assertStaticIdentityAccountNotStored(t *testing.T, ctx context.Context, storage logical.Storage, name string) {
	t.Helper()
	entry, err := storage.Get(ctx, "static-account/"+name)
	require.NoError(t, err)
	assert.Nil(t, entry, "static account %q must not be stored", name)
}

func assertStaticIdentityAccountStored(t *testing.T, ctx context.Context, storage logical.Storage, name string) {
	t.Helper()
	entry, err := storage.Get(ctx, "static-account/"+name)
	require.NoError(t, err)
	assert.NotNil(t, entry, "static account %q must be stored", name)
}

// setupStaticAccountIdentityTest returns a backend whose cached credentials and
// HTTP client are mocked so no request can reach GCP. The returned context also
// routes service account key token exchanges through the mock.
func setupStaticAccountIdentityTest(t *testing.T, cfg config) (*backend, logical.Storage, *staticAccountIdentityTransport, context.Context) {
	t.Helper()
	b, storage := getTestBackend(t)
	saveStaticIdentityConfig(t, storage, cfg)
	transport := newStaticAccountIdentityTransport(t)
	injectStaticIdentityCredentials(t, b, transport, cfg.CredentialsRaw)
	return b, storage, transport, staticIdentityRequestContext(t, transport)
}

func saveStaticIdentityConfig(t *testing.T, storage logical.Storage, cfg config) {
	t.Helper()
	entry, err := logical.StorageEntryJSON("config", cfg)
	require.NoError(t, err)
	require.NoError(t, storage.Put(context.Background(), entry))
}

// injectStaticIdentityCredentials replaces the backend's cached credentials
// and HTTP client. The IAM client is built lazily from the cached HTTP client.
func injectStaticIdentityCredentials(t *testing.T, b *backend, transport *staticAccountIdentityTransport, credentialJSON string) {
	t.Helper()
	b.ClearCaches()
	creds := &google.Credentials{
		ProjectID:   staticIdentityProject,
		TokenSource: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "fake-access-token"}),
	}
	if credentialJSON != "" {
		creds.JSON = []byte(credentialJSON)
	}
	_, err := b.cache.Fetch("credentials", cacheTime, func() (interface{}, error) { return creds, nil })
	require.NoError(t, err)
	client := &http.Client{Transport: &oauth2.Transport{Source: creds.TokenSource, Base: transport}}
	_, err = b.cache.Fetch("HTTPClient", cacheTime, func() (interface{}, error) { return client, nil })
	require.NoError(t, err)
}

func staticIdentityRequestContext(t *testing.T, transport *staticAccountIdentityTransport) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Transport: transport})
}

// setupStaticAccountMetadataTest returns a backend that uses application
// default credentials from a fake metadata server reporting email.
func setupStaticAccountMetadataTest(t *testing.T, email string) (*backend, logical.Storage, *staticAccountIdentityTransport, context.Context, *staticIdentityMetadataServer) {
	t.Helper()
	md := newStaticIdentityMetadataServer(t, email)
	b, storage, transport, ctx := setupStaticAccountIdentityTest(t, config{})
	return b, storage, transport, ctx, md
}

// staticIdentityMetadataServer is a fake GCE metadata server that reports a
// configurable default service account email.
type staticIdentityMetadataServer struct {
	mu          sync.Mutex
	email       string
	unavailable bool
}

func newStaticIdentityMetadataServer(t *testing.T, email string) *staticIdentityMetadataServer {
	t.Helper()
	md := &staticIdentityMetadataServer{email: email}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/email" ||
			r.Header.Get("Metadata-Flavor") != "Google" {
			t.Errorf("unexpected metadata request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected metadata request", http.StatusNotFound)
			return
		}
		md.mu.Lock()
		email, unavailable := md.email, md.unavailable
		md.mu.Unlock()
		if unavailable {
			http.Error(w, "not defined", http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, email)
	}))
	t.Cleanup(server.Close)
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(server.URL, "http://"))
	// Keep a developer's local application default credentials out of tests.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("HOME", t.TempDir())
	return md
}

func (md *staticIdentityMetadataServer) setEmail(email string) {
	md.mu.Lock()
	defer md.mu.Unlock()
	md.email = email
}

func (md *staticIdentityMetadataServer) setUnavailable() {
	md.mu.Lock()
	defer md.mu.Unlock()
	md.unavailable = true
}

type supportedPluginIdentitySystemView struct {
	testSystemView
}

func (s supportedPluginIdentitySystemView) GenerateIdentityToken(context.Context, *pluginutil.IdentityTokenRequest) (*pluginutil.IdentityTokenResponse, error) {
	return &pluginutil.IdentityTokenResponse{}, nil
}

func staticIdentityServiceAccountJSON(t *testing.T, email string) string {
	t.Helper()
	return staticIdentityJSON(t, map[string]string{
		"type": "service_account", "project_id": staticIdentityProject,
		"client_email": email, "client_id": staticIdentityRootID,
		"private_key_id": "fake-key-id", "private_key": staticIdentityPrivateKeyPEM(),
		"token_uri": staticIdentityTokenURL,
	})
}

func staticIdentityImpersonatedCredentials(t *testing.T, target string) string {
	t.Helper()
	return staticIdentityJSON(t, map[string]interface{}{
		"type": "impersonated_service_account",
		"service_account_impersonation_url": strings.Replace(
			staticIdentityImpersonationURL, staticIdentityRootEmail, target, 1,
		),
		"source_credentials": map[string]interface{}{
			"type": "service_account", "client_email": staticIdentitySourceEmail,
			"private_key_id": "fake-key-id", "private_key": "fake-key", "token_uri": staticIdentityTokenURL,
		},
	})
}

var staticIdentityPrivateKeyPEM = sync.OnceValue(func() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
})

// staticIdentityKeyData returns base64 service account key JSON that can be
// exchanged for an access token through the mocked token endpoint.
func staticIdentityKeyData(t *testing.T, email string) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString([]byte(staticIdentityServiceAccountJSON(t, email)))
}

func staticIdentityJSON(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// staticAccountIdentityTransport is a fake for the IAM and OAuth token APIs. It
// knows the mount and other service accounts and records keys and tokens.
type staticAccountIdentityTransport struct {
	t            *testing.T
	mu           sync.Mutex
	keyCreates   []string
	tokensIssued int
	omitEmailIDs map[string]bool
}

func newStaticAccountIdentityTransport(t *testing.T) *staticAccountIdentityTransport {
	return &staticAccountIdentityTransport{t: t, omitEmailIDs: map[string]bool{}}
}

func (tr *staticAccountIdentityTransport) keyCreateIDs() []string {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return append([]string(nil), tr.keyCreates...)
}

func (tr *staticAccountIdentityTransport) tokenCount() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.tokensIssued
}

// setOmitEmail makes IAM lookups by id return accounts without an email.
func (tr *staticAccountIdentityTransport) setOmitEmail(id string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.omitEmailIDs[id] = true
}

func (tr *staticAccountIdentityTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	parts := strings.Split(strings.TrimPrefix(req.URL.Path, "/v1/"), "/")

	var response interface{}
	switch {
	case req.Method == http.MethodPost && req.URL.String() == staticIdentityTokenURL:
		tr.tokensIssued++
		response = map[string]interface{}{"access_token": staticIdentityIssuedToken, "token_type": "Bearer", "expires_in": 3600}
	case req.URL.Host == "iam.googleapis.com" && len(parts) >= 4 &&
		parts[0] == "projects" && (parts[1] == "-" || parts[1] == staticIdentityProject) && parts[2] == "serviceAccounts":
		// IAM rejects service account names that are themselves resource names.
		if req.Method == http.MethodGet && parts[3] == "projects" {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":{"code":404,"message":"not found"}}`)),
				Request:    req,
			}, nil
		}
		account := &iam.ServiceAccount{ProjectId: staticIdentityProject}
		// IAM resolves service account emails case-insensitively and returns the
		// canonical lowercase email.
		switch strings.ToLower(parts[3]) {
		case staticIdentityRootEmail, staticIdentityRootID:
			account.Email, account.UniqueId = staticIdentityRootEmail, staticIdentityRootID
		case staticIdentityOtherEmail, staticIdentityOtherID:
			account.Email, account.UniqueId = staticIdentityOtherEmail, staticIdentityOtherID
		default:
			return tr.unexpected(req)
		}
		if tr.omitEmailIDs[parts[3]] {
			account.Email = ""
		}
		account.Name = "projects/" + staticIdentityProject + "/serviceAccounts/" + account.UniqueId
		switch {
		case req.Method == http.MethodGet && len(parts) == 4:
			response = account
		case req.Method == http.MethodPost && len(parts) == 5 && parts[4] == "keys":
			tr.keyCreates = append(tr.keyCreates, account.UniqueId)
			response = &iam.ServiceAccountKey{
				Name:           fmt.Sprintf("%s/keys/key-%d", account.Name, len(tr.keyCreates)),
				PrivateKeyData: staticIdentityKeyData(tr.t, account.Email),
				PrivateKeyType: privateKeyTypeJson,
				KeyAlgorithm:   keyAlgorithmRSA2k,
			}
		case req.Method == http.MethodDelete && len(parts) == 6 && parts[4] == "keys":
			response = struct{}{}
		default:
			return tr.unexpected(req)
		}
	default:
		return tr.unexpected(req)
	}
	body, err := json.Marshal(response)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    req,
	}, nil
}

func (tr *staticAccountIdentityTransport) unexpected(req *http.Request) (*http.Response, error) {
	tr.t.Helper()
	tr.t.Errorf("unexpected HTTP request: %s %s%s", req.Method, req.URL.Host, req.URL.Path)
	return nil, fmt.Errorf("unexpected mocked HTTP request")
}
