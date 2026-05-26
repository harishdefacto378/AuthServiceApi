namespace AuthService.Services
{
    public interface ITokenService
    {
        /// <summary>
        /// Gets an access token string. Tokens are cached until near expiry.
        /// </summary>
        Task<string> GetAccessTokenAsync(CancellationToken cancellationToken = default);
    }
}
