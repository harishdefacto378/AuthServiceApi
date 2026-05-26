using AuthService.Interfaces;
using AuthService.Services;
using Microsoft.AspNetCore.Mvc;

namespace AuthService.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly ITokenService _tokenService;
        private readonly ILogger<AuthController> _logger;

        public AuthController(ITokenService tokenService, ILogger<AuthController> logger)
        {
            _tokenService = tokenService;
            _logger = logger;
        }

        // Returns only the access_token string
        [HttpGet("token")]
        public async Task<IActionResult> GetToken(CancellationToken cancellationToken)
        {
            _logger.LogInformation("Token endpoint invoked.");
            try
            {
                var token = await _tokenService.GetAccessTokenAsync(cancellationToken);
                // Return plain token string in body; callers can parse/consume as needed.
                return Ok(token);
            }
            catch (Exception ex)
            {
                // Log safe diagnostic; do NOT log secrets or token contents.
                _logger.LogError(ex, "Failed to obtain access token.");
                return StatusCode(StatusCodes.Status500InternalServerError, "Unable to obtain token");
            }
        }
    }
}
