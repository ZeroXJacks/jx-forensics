using System.Text.Json.Serialization;

namespace JxForensics.Ui.Models;

/// <summary>
/// One file found in free space by carving, as the engine reports it.
///
/// There is no record behind this: no name, no owner, no date, no MFT record
/// number. The fields that are empty here are empty because nobody knows them,
/// and the interface must not fill them in from the signature.
/// </summary>
public sealed class CarvedItem
{
    [JsonPropertyName("offset")] public ulong Offset { get; set; }

    [JsonPropertyName("kind")] public string Kind { get; set; } = string.Empty;

    /// <summary>Bytes from the signature to the format's end marker; 0 when unfinished.</summary>
    [JsonPropertyName("size")] public ulong Size { get; set; }

    [JsonPropertyName("clusters")] public ulong Clusters { get; set; }

    [JsonPropertyName("complete")] public bool Complete { get; set; }

    [JsonPropertyName("sha256")] public string? Sha256 { get; set; }

    [JsonPropertyName("extracted")] public string? Extracted { get; set; }
}
