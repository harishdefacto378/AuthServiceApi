using Azure.Security.KeyVault.Secrets;
using AuthService.Models;
using Microsoft.Extensions.Caching.Memory;
using System.Net.Http;
using System.Text.Json;

namespace AuthService.Services
{
    public class TokenService : ITokenService
    {
        private const string TokenCachePrefix = "access_token:";

        private readonly SecretClient _secretClient;
        private readonly IMemoryCache _cache;
        private readonly IHttpClientFactory _httpFactory;
        private readonly ILogger<TokenService> _logger;

        private readonly TimeSpan _secretCacheDuration;
        private readonly int _tokenSafetyMarginSeconds;
        private readonly SemaphoreSlim _tokenSemaphore = new(1, 1);

        private static readonly JsonSerializerOptions JsonOptions =
            new() { PropertyNameCaseInsensitive = true };

        public TokenService(
            SecretClient secretClient,
            IMemoryCache cache,
            IHttpClientFactory httpFactory,
            ILogger<TokenService> logger,
            IConfiguration configuration)
        {
            _secretClient = secretClient ?? throw new ArgumentNullException(nameof(secretClient));
            _cache = cache ?? throw new ArgumentNullException(nameof(cache));
            _httpFactory = httpFactory ?? throw new ArgumentNullException(nameof(httpFactory));
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));

            _secretCacheDuration = TimeSpan.FromMinutes(configuration.GetValue("SecretCacheMinutes", 20));
            _tokenSafetyMarginSeconds = configuration.GetValue("TokenCacheSafetyMarginSeconds", 60);
        }

        public async Task<string> GetAccessTokenAsync(CancellationToken cancellationToken = default)
        {
            _logger.LogInformation("Token acquisition started.");

            // 🔐 Direct Key Vault calls (NO config mapping layer)
            var clientId = await GetSecretAsync("ClientId", cancellationToken);
            var clientSecret = await GetSecretAsync("ClientSecret", cancellationToken);
            var tenantId = await GetSecretAsync("TenantId", cancellationToken);

            // Validate
            if (string.IsNullOrWhiteSpace(clientId) ||
                string.IsNullOrWhiteSpace(clientSecret) ||
                string.IsNullOrWhiteSpace(tenantId))
            {
                _logger.LogError("Missing required Key Vault secrets.");
                throw new InvalidOperationException("Key Vault secrets are missing or empty.");
            }

            var scope = "https://graph.microsoft.com/.default";

            var tokenCacheKey = $"{TokenCachePrefix}{tenantId}:{clientId}:{scope}";

            if (_cache.TryGetValue<string>(tokenCacheKey, out var cachedToken) &&
                !string.IsNullOrWhiteSpace(cachedToken))
            {
                _logger.LogDebug("Token cache hit.");
                return cachedToken;
            }

            await _tokenSemaphore.WaitAsync(cancellationToken);
            try
            {
                if (_cache.TryGetValue<string>(tokenCacheKey, out cachedToken))
                    return cachedToken;

                var url =
                    $"https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/token";

                var client = _httpFactory.CreateClient("TokenClient");

                var form = new Dictionary<string, string>
            {
                { "client_id", clientId },
                { "client_secret", clientSecret },
                { "scope", scope },
                { "grant_type", "client_credentials" }
            };

                using var response = await client.PostAsync(url, new FormUrlEncodedContent(form), cancellationToken);

                response.EnsureSuccessStatusCode();

                var content = await response.Content.ReadAsStringAsync(cancellationToken);

                var token = JsonSerializer.Deserialize<TokenResponse>(content, JsonOptions);

                if (token == null || string.IsNullOrWhiteSpace(token.AccessToken))
                {
                    throw new InvalidOperationException("Invalid token response.");
                }

                var expiresIn = Math.Max(1, token.ExpiresIn - _tokenSafetyMarginSeconds);

                _cache.Set(tokenCacheKey, token.AccessToken,
                    TimeSpan.FromSeconds(expiresIn));

                _logger.LogInformation("Token generated successfully.");

                return token.AccessToken;
            }
            finally
            {
                _tokenSemaphore.Release();
            }
        }

        private async Task<string> GetSecretAsync(string secretName, CancellationToken ct)
        {
            try
            {
                var secret = await _secretClient.GetSecretAsync(secretName, cancellationToken: ct);

                if (secret?.Value?.Value == null)
                    throw new Exception($"Secret '{secretName}' is null or empty.");

                return secret.Value.Value;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to fetch secret: {SecretName}", secretName);
                throw;
            }
        }
    }
}
