using System.Text.Json.Serialization;

namespace JxForensics.Ui.Models;

/// <summary>
/// One line of the JSONL contract emitted by the Rust core. The field names
/// here must stay in step with <c>docs/jsonl-contract.md</c>.
/// </summary>
public sealed class ScanRecord
{
    [JsonPropertyName("mft_record")]
    public uint MftRecord { get; set; }

    [JsonPropertyName("sequence")]
    public ushort Sequence { get; set; }

    [JsonPropertyName("type")]
    public string Kind { get; set; } = "FILE";

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("path")]
    public string Path { get; set; } = string.Empty;

    [JsonPropertyName("size")]
    public ulong Size { get; set; }

    [JsonPropertyName("confidence")]
    public double Confidence { get; set; }

    [JsonPropertyName("verdict")]
    public string Verdict { get; set; } = string.Empty;

    [JsonPropertyName("clusters_total")]
    public ulong ClustersTotal { get; set; }

    [JsonPropertyName("clusters_reallocated")]
    public ulong ClustersReallocated { get; set; }

    [JsonPropertyName("sha256")]
    public string? Sha256 { get; set; }

    public string SizeText => Size switch
    {
        < 1024 => $"{Size} B",
        < 1024 * 1024 => $"{Size / 1024.0:0.0} KB",
        < 1024UL * 1024 * 1024 => $"{Size / (1024.0 * 1024):0.0} MB",
        _ => $"{Size / (1024.0 * 1024 * 1024):0.00} GB",
    };

    public string ConfidenceText => Confidence.ToString("0.00");
}
