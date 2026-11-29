using System.Diagnostics.CodeAnalysis;
using Aiursoft.EsrpSign.Entities;
using Aiursoft.UiStack.Layout;

namespace Aiursoft.EsrpSign.Models.ApiKeysViewModels;

[ExcludeFromCodeCoverage]
public class DeleteViewModel : UiStackLayoutViewModel
{
    public DeleteViewModel()
    {
        PageTitle = "Revoke API Key";
    }

    public required PersonalApiKey Key { get; init; }
}
