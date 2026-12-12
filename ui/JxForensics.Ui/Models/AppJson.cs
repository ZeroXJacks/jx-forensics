using System.Text.Json.Serialization;

namespace JxForensics.Ui.Models;

/// <summary>
/// Source-generated serialization. Nothing here reflects over types at run time,
/// which is what makes the trimmed Windows build safe: a trimmed app loses the
/// reflection metadata that <c>JsonSerializer.Deserialize&lt;T&gt;</c> would need.
/// </summary>
[JsonSourceGenerationOptions(
    GenerationMode = JsonSourceGenerationMode.Default,
    PropertyNameCaseInsensitive = false,
    WriteIndented = false)]
[JsonSerializable(typeof(ScanRecord))]
[JsonSerializable(typeof(CarvedItem))]
[JsonSerializable(typeof(VolumeInfo))]
public sealed partial class AppJson : JsonSerializerContext
{
}
