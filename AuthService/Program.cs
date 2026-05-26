using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using AuthService.Health;
using AuthService.Services;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Polly;
using Polly.Extensions.Http;
using System.Net.Http;

var builder = WebApplication.CreateBuilder(args);

// Validate KeyVaultUrl early (fail fast)
var keyVaultUrl = builder.Configuration["KeyVaultUrl"];
if (string.IsNullOrWhiteSpace(keyVaultUrl))
{
    var lf = LoggerFactory.Create(lb => lb.AddConsole());
    lf.CreateLogger("StartupValidation").LogCritical("KeyVaultUrl configuration is missing or empty. Set 'KeyVaultUrl' in configuration.");
    throw new InvalidOperationException("KeyVaultUrl configuration is required.");
}

// Register SecretClient
builder.Services.AddSingleton(_ => new SecretClient(new Uri(keyVaultUrl), new DefaultAzureCredential()));

// Memory cache for secrets and tokens
builder.Services.AddMemoryCache();

// Configure HttpClientFactory with Polly policies for token endpoint calls
static IAsyncPolicy<HttpResponseMessage> GetRetryPolicy()
{
    return HttpPolicyExtensions
        .HandleTransientHttpError()
        .WaitAndRetryAsync(
            retryCount: 3,
            sleepDurationProvider: retryAttempt => TimeSpan.FromSeconds(Math.Pow(2, retryAttempt))
        );
}

static IAsyncPolicy<HttpResponseMessage> GetCircuitBreakerPolicy()
{
    return HttpPolicyExtensions
        .HandleTransientHttpError()
        .CircuitBreakerAsync(
            handledEventsAllowedBeforeBreaking: 5,
            durationOfBreak: TimeSpan.FromSeconds(30)
        );
}

builder.Services.AddHttpClient("TokenClient")
    .ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(30))
    .AddPolicyHandler(GetRetryPolicy())
    .AddPolicyHandler(GetCircuitBreakerPolicy());

// Register TokenService and dependencies
builder.Services.AddScoped<ITokenService, TokenService>();

// Health checks
builder.Services.AddHealthChecks()
    .AddCheck<KeyVaultHealthCheck>("keyvault");

// Controllers, swagger
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();
app.UseAuthorization();
app.MapControllers();

// Health check endpoint
app.MapHealthChecks("/health");

app.Run();
