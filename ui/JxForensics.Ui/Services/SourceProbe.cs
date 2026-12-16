using JxForensics.Ui.Models;

namespace JxForensics.Ui.Services;

/// <summary>
/// Why a file cannot be scanned. The screen needs the reason, not only the
/// fact: "not available" told a first-time user nothing, and a scan that then
/// produced an empty register read as "the tool found nothing".
/// </summary>
public enum SourceProblemKind
{
    /// <summary>The engine read a volume: there is no problem.</summary>
    None,

    /// <summary>Smaller than one boot sector, so there is nothing to read.</summary>
    TooSmall,

    /// <summary>A partition table at offset 0: this is a disk, not a volume.</summary>
    WholeDisk,

    /// <summary>Readable, but the boot sector is not a filesystem this build reads.</summary>
    NotAVolume,

    /// <summary>The engine could not read the file at all; <see cref="SourceProbe.Detail"/> says why.</summary>
    Unreadable,
}

/// <summary>
/// The result of looking at a file before scanning it: the volume facts when it
/// is one, or what it turned out to be instead.
/// </summary>
public sealed record SourceProbe(
    VolumeInfo? Volume,
    SourceProblemKind Kind,
    long Length = 0,
    string Detail = "",
    ulong PartitionOffset = 0,
    ulong PartitionSectors = 0)
{
    /// <summary>True only when there is a volume to scan.</summary>
    public bool IsUsable => Kind == SourceProblemKind.None && Volume is not null;

    public static SourceProbe Ok(VolumeInfo volume) => new(volume, SourceProblemKind.None);

    public static SourceProbe Failed(SourceProblemKind kind) => new(null, kind);

    /// <summary>The sector the first partition starts at, as the dd skip count.</summary>
    public ulong PartitionStartSector => PartitionOffset / 512;
}
