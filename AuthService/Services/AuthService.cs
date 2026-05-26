using AuthService.Interfaces;
using Azure.Security.KeyVault.Secrets;
using System.Text.Json;

namespace AuthService.Services
{
    public class AuthService : IAuthService
    {
        private readonly IConfiguration _config;
        private readonly HttpClient _httpClient;
        private readonly SecretClient _secretClient;

        public AuthService(
            IConfiguration config,
            HttpClient httpClient,
            SecretClient secretClient)
        {
            _config = config;
            _httpClient = httpClient;
            _secretClient = secretClient;
        }

        public async Task<string> GetAccessTokenAsync()
        {
            // 🔐 Fetch secrets from Key Vault
            var tenantId = (await _secretClient.GetSecretAsync("TenantId")).Value.Value;
            var clientId = (await _secretClient.GetSecretAsync("ClientId")).Value.Value;
            var clientSecret = (await _secretClient.GetSecretAsync("ClientSecret")).Value.Value;

            var url = $"https://login.microsoftonline.com/{tenantId}/oauth2/v2.0/token";

            var body = new Dictionary<string, string>
        {
            { "client_id", clientId },
            { "client_secret", clientSecret },
            { "scope", "https://graph.microsoft.com/.default" },
            { "grant_type", "client_credentials" }
        };

            var response = await _httpClient.PostAsync(
                url,
                new FormUrlEncodedContent(body)
            );

            response.EnsureSuccessStatusCode();

            var json = await response.Content.ReadAsStringAsync();

            var tokenObj = JsonSerializer.Deserialize<JsonElement>(json);

            return tokenObj.GetProperty("access_token").GetString();
        }
    }
}
