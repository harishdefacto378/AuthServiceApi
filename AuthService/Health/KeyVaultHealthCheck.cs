using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace AuthService.Health
{
    public class KeyVaultHealthCheck : IHealthCheck
    {
        private readonly SecretClient _secretClient;
        private readonly ILogger<KeyVaultHealthCheck> _logger;

        public KeyVaultHealthCheck(SecretClient secretClient, ILogger<KeyVaultHealthCheck> logger)
        {
            _secretClient = secretClient ?? throw new ArgumentNullException(nameof(secretClient));
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        }

        public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
        {
            try
            {
                // Perform a lightweight call to Key Vault by enumerating properties of secrets.
                await foreach (var _ in _secretClient.GetPropertiesOfSecretsAsync(cancellationToken))
                {
                    // We only need to confirm we can enumerate; exit early.
                    break;
                }

                return HealthCheckResult.Healthy("Key Vault accessible.");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Key Vault health check failed.");
                return HealthCheckResult.Unhealthy("Key Vault not accessible.", ex);
            }
        }
    }
}
