using System.Diagnostics.CodeAnalysis;
using Aiursoft.EsrpSign.Entities;
using Aiursoft.UiStack.Layout;

namespace Aiursoft.EsrpSign.Models.ApiKeysViewModels;

[ExcludeFromCodeCoverage]
public class UsageViewModel : UiStackLayoutViewModel
{
    public UsageViewModel()
    {
        PageTitle = "API Key Usage";
    }

    public required PersonalApiKey Key { get; init; }
    public string? RawKey { get; init; }
    public required string BaseUrl { get; init; }
}
