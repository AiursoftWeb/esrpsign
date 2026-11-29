using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.RegularExpressions;
using Aiursoft.EsrpSign.Entities;
using Aiursoft.EsrpSign.SDK.Models;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.EsrpSign.Tests.IntegrationTests;

[TestClass]
public sealed class ApiKeysControllerTests : TestBase
{
    private const string ApiPath = "/api/v1/signing-keys";

    [TestMethod]
    public async Task CreateSupports100YearCapAndRedirectsToOneTimeUsagePage()
    {
        await LoginAsAdmin();

        // Exceeding 100 years (36500 days) or < 1 day is rejected.
        using (var tooLong = await PostForm("/ApiKeys/Create", new Dictionary<string, string>
        {
            ["Name"] = "Over 100 Years",
            ["ExpirationDays"] = "36501"
        }))
        {
            Assert.AreEqual(HttpStatusCode.OK, tooLong.StatusCode);
        }

        using (var zeroDays = await PostForm("/ApiKeys/Create", new Dictionary<string, string>
        {
            ["Name"] = "Zero Days",
            ["ExpirationDays"] = "0"
        }))
        {
            Assert.AreEqual(HttpStatusCode.OK, zeroDays.StatusCode);
        }

        // Exactly 100 years (36500 days) is accepted and redirects to /ApiKeys/Usage/{id}.
        using var created = await PostForm("/ApiKeys/Create", new Dictionary<string, string>
        {
            ["Name"] = "Century Signing Key",
            ["ExpirationDays"] = "36500"
        });
        AssertRedirect(created, "/ApiKeys/Usage/", exact: false);
        var usageUrl = created.Headers.Location!.OriginalString;
        var keyId = ParseUsageKeyId(usageUrl);

        try
        {
            using (var firstUsage = await Http.GetAsync(usageUrl))
            {
                firstUsage.EnsureSuccessStatusCode();
                var html = await firstUsage.Content.ReadAsStringAsync();
                Assert.Contains("Century Signing Key", html, StringComparison.Ordinal);
                Assert.Contains("ESRP_API_KEY", html, StringComparison.Ordinal);
                Assert.Contains("AddEsrpSignSdk", html, StringComparison.Ordinal);
                var match = Regex.Match(html, @"esrp_[A-F0-9]{64}");
                Assert.IsTrue(match.Success, "Expected raw key to be shown once on Usage page.");

                // Reloading Usage must no longer reveal the raw key.
                using var secondUsage = await Http.GetAsync(usageUrl);
                secondUsage.EnsureSuccessStatusCode();
                var secondHtml = await secondUsage.Content.ReadAsStringAsync();
                Assert.DoesNotContain(match.Value, secondHtml, StringComparison.Ordinal);
            }

            await using var scope = Server!.Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var key = await db.PersonalApiKeys.SingleAsync(k => k.Id == keyId);
            Assert.IsGreaterThan(DateTime.UtcNow.AddDays(36499), key.ExpirationTime);
        }
        finally
        {
            await RemoveKeyAsync(keyId);
        }
    }

    [TestMethod]
    public async Task UsageTelemetryEditNonRotatingAndDeleteFlowWorkEndToEnd()
    {
        await LoginAsAdmin();

        using var created = await PostForm("/ApiKeys/Create", new Dictionary<string, string>
        {
            ["Name"] = "Release Pipeline",
            ["ExpirationDays"] = "30"
        });
        AssertRedirect(created, "/ApiKeys/Usage/", exact: false);
        var usageUrl = created.Headers.Location!.OriginalString;
        var keyId = ParseUsageKeyId(usageUrl);

        try
        {
            string rawKey;
            using (var usageResp = await Http.GetAsync(usageUrl))
            {
                usageResp.EnsureSuccessStatusCode();
                var match = Regex.Match(await usageResp.Content.ReadAsStringAsync(), @"esrp_[A-F0-9]{64}");
                Assert.IsTrue(match.Success);
                rawKey = match.Value;
            }

            string originalHash;
            await using (var scope = Server!.Services.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
                var key = await db.PersonalApiKeys.SingleAsync(k => k.Id == keyId);
                originalHash = key.KeyHash;
                Assert.IsNull(key.LastUsedAt);
                Assert.AreEqual(0L, key.TotalUses);
            }

            // Authenticate via Bearer token twice and confirm LastUsedAt & TotalUses increment.
            Http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", rawKey);
            var signPath = $"{ApiPath}/{Guid.NewGuid():D}/sign";
            var signBody = new SignRequest { Data = [1, 2, 3], Passphrase = "long test password" };
            using (var firstCall = await Http.PostAsJsonAsync(signPath, signBody))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, firstCall.StatusCode);
            }
            using (var secondCall = await Http.PostAsJsonAsync(signPath, signBody))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, secondCall.StatusCode);
            }

            await using (var scope = Server!.Services.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
                var key = await db.PersonalApiKeys.SingleAsync(k => k.Id == keyId);
                Assert.IsNotNull(key.LastUsedAt);
                Assert.AreEqual(2L, key.TotalUses);
            }

            // Index renders KPI table with sortable headers and pagination hooks.
            using (var indexResp = await Http.GetAsync("/ApiKeys"))
            {
                indexResp.EnsureSuccessStatusCode();
                var html = await indexResp.Content.ReadAsStringAsync();
                Assert.Contains("Release Pipeline", html, StringComparison.Ordinal);
                Assert.Contains("data-sort-key=\"name\"", html, StringComparison.Ordinal);
                Assert.Contains("data-page-size=\"50\"", html, StringComparison.Ordinal);
                Assert.Contains("data-calls=\"2\"", html, StringComparison.Ordinal);
            }

            // Edit GET & POST: reject > 100 years, accept valid non-rotating update.
            using (var editPage = await Http.GetAsync($"/ApiKeys/Edit/{keyId}"))
            {
                editPage.EnsureSuccessStatusCode();
                var html = await editPage.Content.ReadAsStringAsync();
                Assert.Contains("Release Pipeline", html, StringComparison.Ordinal);
                Assert.Contains("data-set-expire-days=\"36500\"", html, StringComparison.Ordinal);
            }

            var tooFarExpiration = DateTime.UtcNow.AddDays(36502)
                .ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture);
            using (var editTooFar = await PostForm($"/ApiKeys/Edit/{keyId}", new Dictionary<string, string>
            {
                ["Name"] = "Release Pipeline Renamed",
                ["ExpirationTime"] = tooFarExpiration
            }))
            {
                Assert.AreEqual(HttpStatusCode.OK, editTooFar.StatusCode);
            }

            var validExpiration = DateTime.UtcNow.AddYears(50)
                .ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture);
            using (var editValid = await PostForm($"/ApiKeys/Edit/{keyId}", new Dictionary<string, string>
            {
                ["Name"] = "Release Pipeline Renamed",
                ["ExpirationTime"] = validExpiration
            }))
            {
                AssertRedirect(editValid, "/ApiKeys");
            }

            await using (var scope = Server!.Services.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
                var key = await db.PersonalApiKeys.SingleAsync(k => k.Id == keyId);
                Assert.AreEqual("Release Pipeline Renamed", key.Name);
                Assert.AreEqual(originalHash, key.KeyHash, "Edit must not rotate the key secret.");
            }

            // Original Bearer token still authenticates after non-rotating Edit and increments TotalUses to 3.
            using (var thirdCall = await Http.PostAsJsonAsync(signPath, signBody))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, thirdCall.StatusCode);
            }
            await using (var scope = Server!.Services.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
                var key = await db.PersonalApiKeys.SingleAsync(k => k.Id == keyId);
                Assert.AreEqual(3L, key.TotalUses);
            }

            // Dedicated Delete GET & POST confirmation revokes immediately.
            using (var deletePage = await Http.GetAsync($"/ApiKeys/Delete/{keyId}"))
            {
                deletePage.EnsureSuccessStatusCode();
                var html = await deletePage.Content.ReadAsStringAsync();
                Assert.Contains("Release Pipeline Renamed", html, StringComparison.Ordinal);
            }

            using (var deletePost = await PostForm($"/ApiKeys/Delete/{keyId}", []))
            {
                AssertRedirect(deletePost, "/ApiKeys");
            }

            using (var afterRevoke = await Http.PostAsJsonAsync(signPath, signBody))
            {
                Assert.AreEqual(HttpStatusCode.Unauthorized, afterRevoke.StatusCode);
            }
        }
        finally
        {
            await RemoveKeyAsync(keyId);
        }
    }

    [TestMethod]
    public async Task ApiKeysAreIsolatedAcrossUsers()
    {
        await RegisterAndLoginAsync();
        using var created = await PostForm("/ApiKeys/Create", new Dictionary<string, string>
        {
            ["Name"] = "Owner Key",
            ["ExpirationDays"] = "7"
        });
        AssertRedirect(created, "/ApiKeys/Usage/", exact: false);
        var keyId = ParseUsageKeyId(created.Headers.Location!.OriginalString);

        try
        {
            // Switch to another user and verify Usage / Edit / Delete / Revoke all return 404.
            await RegisterAndLoginAsync();

            using (var usageOther = await Http.GetAsync($"/ApiKeys/Usage/{keyId}"))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, usageOther.StatusCode);
            }
            using (var editGetOther = await Http.GetAsync($"/ApiKeys/Edit/{keyId}"))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, editGetOther.StatusCode);
            }
            using (var editPostOther = await PostForm($"/ApiKeys/Edit/{keyId}", new Dictionary<string, string>
            {
                ["Name"] = "Hijacked",
                ["ExpirationTime"] = DateTime.UtcNow.AddDays(30).ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture)
            }, "/ApiKeys/Create"))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, editPostOther.StatusCode);
            }
            using (var deleteGetOther = await Http.GetAsync($"/ApiKeys/Delete/{keyId}"))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, deleteGetOther.StatusCode);
            }
            using (var deletePostOther = await PostForm($"/ApiKeys/Delete/{keyId}", [], "/ApiKeys/Create"))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, deletePostOther.StatusCode);
            }
            using (var revokeOther = await PostForm($"/ApiKeys/Revoke/{keyId}", [], "/ApiKeys/Create"))
            {
                Assert.AreEqual(HttpStatusCode.NotFound, revokeOther.StatusCode);
            }
        }
        finally
        {
            await RemoveKeyAsync(keyId);
        }
    }

    private static int ParseUsageKeyId(string usageLocation)
    {
        var match = Regex.Match(usageLocation, @"/ApiKeys/Usage/(\d+)$");
        Assert.IsTrue(match.Success, $"Unexpected Usage location: {usageLocation}");
        return int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture);
    }

    private async Task RemoveKeyAsync(int keyId)
    {
        await using var scope = Server!.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
        var existing = await db.PersonalApiKeys.SingleOrDefaultAsync(k => k.Id == keyId);
        if (existing != null)
        {
            db.PersonalApiKeys.Remove(existing);
            await db.SaveChangesAsync();
        }
    }
}
