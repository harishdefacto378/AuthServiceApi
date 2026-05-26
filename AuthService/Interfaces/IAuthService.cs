namespace AuthService.Interfaces
{
    public interface IAuthService
    {
        Task<string> GetAccessTokenAsync();
    }
}
