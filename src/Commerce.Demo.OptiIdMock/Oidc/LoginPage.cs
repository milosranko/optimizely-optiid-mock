using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Commerce.Demo.OptiIdMock.Data;
using Microsoft.AspNetCore.Antiforgery;

namespace Commerce.Demo.OptiIdMock.Oidc;

/// <summary>
/// HTML for the mock: the user picker, the form_post auto-submit page and plain messages.
/// Every value from the data file or the request is HTML-encoded; each page sets its own CSP.
/// </summary>
public static class LoginPage
{
    private const string Style = """
        body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:46rem;color:#1b1b1b}
        h1{font-size:1.4rem}.note{color:#666;font-size:.9rem}
        button.user{display:block;width:100%;text-align:left;margin:.5rem 0;padding:.75rem 1rem;border:1px solid #ccc;border-radius:6px;background:#fff;cursor:pointer}
        button.user:hover,button.user.hint{border-color:#0037ff;background:#f3f6ff}
        .email{color:#555}.roles{font-size:.85rem;margin-top:.3rem}.none{color:#b00020}
        button.cancel{margin-top:1rem;background:none;border:none;color:#0037ff;cursor:pointer;padding:0}
        """;

    private static readonly HtmlEncoder Html = HtmlEncoder.Default;

    public static IResult Picker(AuthorizeRequest request, MockDirectory directory, AntiforgeryTokenSet antiforgery)
    {
        var html = new StringBuilder();
        html.Append($"<h1>Sign in to {E(directory.Organization.Name)}</h1>");
        html.Append("<p class=note>Local Opti ID mock: pick a user. Users, groups and roles come from <code>optiid-mock.json</code>.</p>");
        html.Append("<form method=post action=\"authorize/select\">");
        html.Append($"<input type=hidden name=\"{E(antiforgery.FormFieldName)}\" value=\"{E(antiforgery.RequestToken ?? "")}\">");
        foreach (var (name, value) in request.ToForm())
        {
            html.Append($"<input type=hidden name=\"{E(name)}\" value=\"{E(value)}\">");
        }

        // The login_hint user goes first and is highlighted.
        foreach (var user in directory.Users.OrderByDescending(u => request.IsHintFor(u)))
        {
            html.Append($"<button class=\"user{(request.IsHintFor(user) ? " hint" : "")}\" name=user_id value=\"{E(user.Id)}\">");
            html.Append($"<strong>{E(user.DisplayName)}</strong> <span class=email>{E(user.Email)}</span>");
            var groups = user.Groups.Select(id => directory.FindGroup(id)?.Name ?? id);
            html.Append($"<div class=roles>Groups: {E(string.Join(", ", groups))}</div>");
            var access = directory.GetInstanceAccess(user);
            if (access.Count == 0)
            {
                html.Append("<div class=\"roles none\">No access to any instance</div>");
            }
            foreach (var item in access)
            {
                html.Append($"<div class=roles>{E(item.Instance.Name)}: {E(string.Join(", ", item.Roles))}</div>");
            }
            html.Append("</button>");
        }
        html.Append("<button class=cancel name=cancel value=1>Cancel sign-in</button></form>");

        return Page("Opti ID mock: sign in", html.ToString(),
            $"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {Origin(request.RedirectUri!)}; frame-ancestors 'none'");
    }

    /// <summary>response_mode=form_post: posts the response parameters to the client's redirect URI.</summary>
    public static IResult FormPost(string redirectUri, IEnumerable<KeyValuePair<string, string>> parameters)
    {
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var html = new StringBuilder();
        html.Append($"<form id=f method=post action=\"{E(redirectUri)}\">");
        foreach (var (name, value) in parameters)
        {
            html.Append($"<input type=hidden name=\"{E(name)}\" value=\"{E(value)}\">");
        }
        html.Append("<noscript><button>Continue</button></noscript></form>");
        html.Append($"<script nonce=\"{nonce}\">document.getElementById('f').submit()</script>");

        return Page("Opti ID mock: signing in", html.ToString(),
            $"default-src 'none'; script-src 'nonce-{nonce}'; form-action {Origin(redirectUri)}; frame-ancestors 'none'");
    }

    public static IResult Message(string title, string message, int statusCode = StatusCodes.Status200OK) =>
        Page(title, $"<h1>{E(title)}</h1><p>{E(message)}</p>",
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'", statusCode);

    private static IResult Page(string title, string body, string csp, int statusCode = StatusCodes.Status200OK) =>
        new HtmlPageResult(
            $"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>{E(title)}</title><style>{Style}</style></head><body>{body}</body></html>",
            csp, statusCode);

    private static string Origin(string url) => new Uri(url).GetLeftPart(UriPartial.Authority);

    private static string E(string value) => Html.Encode(value);

    private sealed class HtmlPageResult(string html, string csp, int statusCode) : IResult
    {
        public Task ExecuteAsync(HttpContext context)
        {
            context.Response.StatusCode = statusCode;
            context.Response.Headers.ContentSecurityPolicy = csp;
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            context.Response.ContentType = "text/html; charset=utf-8";
            return context.Response.WriteAsync(html);
        }
    }
}
