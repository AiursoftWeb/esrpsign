using System.ComponentModel.DataAnnotations;

namespace Aiursoft.EsrpSign.SDK.Models;

public sealed class CreateSigningKeyRequest
{
    // Matches non-control characters in both .NET and non-Unicode JavaScript RegExp (jQuery Validate).
    public const string NamePattern = @"[^\x00-\x1F\x7F-\x9F]+";

    public const string NameErrorMessage = "The Name field cannot contain control characters.";

    [Required]
    [MaxLength(64)]
    [RegularExpression(NamePattern, ErrorMessage = NameErrorMessage)]
    public string Name { get; set; } = string.Empty;

    [Required]
    [StringLength(256, MinimumLength = 12)]
    public string Passphrase { get; set; } = string.Empty;
}
